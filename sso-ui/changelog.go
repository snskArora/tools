package main

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"time"

	"github.com/lib/pq"
)

// dbUser is this service's role in Postgres. Every other writer is the user script.
const dbUser = "sso_ui"

// change is one line of the change log. It never holds an email address.
type change struct {
	ID       int64
	At       time.Time
	By       string // the database role that wrote it; Postgres fills it in
	Actor    string
	ActorID  string
	Action   string
	Person   string
	PersonID string
	Detail   string
}

type changeLog interface {
	Add(ctx context.Context, c change) error
	// List returns the newest entries first: those about or by the person if one is given, and older than before if it is not 0.
	List(ctx context.Context, person string, before int64, limit int) ([]change, error)
}

type Postgres struct{ db *sql.DB }

func openPostgres(url string) (*Postgres, error) {
	c, err := pq.NewConnector(url)
	if err != nil {
		return nil, errors.New("the database URL is not valid")
	}
	c.Dialer(dbDialer{})
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(30 * time.Minute)
	return &Postgres{db: db}, nil
}

const dbPatience = 3 * time.Second

// dbDialer limits every read and write. lib/pq alone waits forever for a database that hangs after
// it accepted the connection, whatever the context says, and the request would keep s.accounts locked.
type dbDialer struct{}

func (d dbDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialTimeout(network, address, dbPatience)
}
func (d dbDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}
func (dbDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: dbPatience}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return dbConn{c}, nil
}

type dbConn struct{ net.Conn }

func (c dbConn) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(dbPatience))
	return c.Conn.Read(b)
}
func (c dbConn) Write(b []byte) (int, error) {
	c.SetWriteDeadline(time.Now().Add(dbPatience))
	return c.Conn.Write(b)
}

func (p *Postgres) Add(ctx context.Context, c change) error {
	ctx, cancel := context.WithTimeout(ctx, dbPatience)
	defer cancel()
	_, err := p.db.ExecContext(ctx, `insert into change_log (actor, actor_id, action, person, person_id, detail) values ($1, $2, $3, $4, $5, $6)`,
		c.Actor, c.ActorID, c.Action, c.Person, c.PersonID, c.Detail)
	return err
}

func (p *Postgres) List(ctx context.Context, person string, before int64, limit int) ([]change, error) {
	ctx, cancel := context.WithTimeout(ctx, dbPatience)
	defer cancel()
	rows, err := p.db.QueryContext(ctx, `select id, at, written_by, actor, actor_id, action, person, person_id, detail from change_log
		where ($1 = '' or person_id = $1 or actor_id = $1) and ($2 = 0 or id < $2) order by id desc limit $3`, person, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []change
	for rows.Next() {
		var c change
		if err := rows.Scan(&c.ID, &c.At, &c.By, &c.Actor, &c.ActorID, &c.Action, &c.Person, &c.PersonID, &c.Detail); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func by(actor *Identity, action string, person *Identity, detail string) change {
	c := change{Actor: actor.Traits.Username, ActorID: actor.ID, Action: action, Detail: detail}
	if person != nil {
		c.Person, c.PersonID = person.Traits.Username, person.ID
	}
	return c
}

// record writes the change to the log. Whoever gives access calls it first and stops on an error;
// whoever takes access away goes on, and the pod's own log then is the only trace.
func (s *Server) record(ctx context.Context, c change) error {
	err := s.changes.Add(context.WithoutCancel(ctx), c)
	attrs := []any{"action", c.Action, "actor", c.ActorID, "person", c.PersonID, "detail", c.Detail}
	if err != nil {
		s.log.Error("change is NOT in the change log", append(attrs, "err", err)...)
		return err
	}
	s.log.Info("change", attrs...)
	return nil
}

// failed adds that the change just recorded did not happen.
func (s *Server) failed(ctx context.Context, c change) {
	c.Detail = "did not happen: " + actionText(c.Action) + " " + c.Detail
	c.Action = "failed"
	s.record(ctx, c)
}

var actions = map[string]string{
	"role.give": "gave", "role.take": "took away",
	"role.create": "created role", "role.change": "changed role", "role.restore": "put role back", "role.keep": "kept a change made in the app",
	"role.delete": "deleted role", "role.pending": "role is pending", "role.ready": "role is ready again",
	"bundle.create": "created bundle", "bundle.change": "changed bundle", "bundle.delete": "deleted bundle",
	"person.create": "created account", "person.disable": "disabled", "person.enable": "enabled", "person.delete": "deleted account",
	"person.signout": "signed out everywhere", "person.username": "changed username", "person.email": "changed email",
	"person.email_verify": "verified email", "person.totp_reset": "reset two-step verification", "person.password_link": "made a password link",
	"group.change":  "changed koshpal groups",
	"invite.create": "created invite", "invite.cancel": "cancelled invite", "failed": "failed",
}

func actionText(a string) string {
	if t := actions[a]; t != "" {
		return t
	}
	return a
}
