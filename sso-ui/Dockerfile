FROM scratch
COPY dist/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY dist/sso-ui /sso-ui
USER 65532:65532
EXPOSE 3000 3001
ENTRYPOINT ["/sso-ui"]
