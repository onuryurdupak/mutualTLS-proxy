# mutualTLS-proxy

#### DESCRIPTION:

**mutualTLS-proxy** handles TLS termination for ingress initiated two-way TLS (mutual authentication) and acts as a gateway for inbound traffic.

It does **not** check CRL for revoked certificates. 

#### USAGE:

**mutualTLS-proxy** is ideally deployed as an OS service providing following features:

- Automatic start-up after server reboots.
- Automatic restart upon application crashes.

We will cover an example setup which works for `Ubuntu Server 22.04`.

1. Copy `mutualTLS-proxy_linux_x64` to designated server's `/opt/mutualTLS/` folder. Rename the binary to `mutualTLS-proxy`.
 
2. Create service file at `/etc/systemd/system/mutualTLS-proxy.service` with following service config:

```
[Service]
Environment="SERVE_ADDR=:443"
Environment="PATH_SERVER_KEY_FILE=/etc/ssl/private/your-server-private-key.key"
Environment="PATH_SERVER_CERT_FILE=/etc/ssl/certs/your-server-certificate.crt"
Environment="DIR_CLIENT_CA_FILES=/opt/mutualTLS/clientCAs"
Environment="ROUTE_BASE_ADDR=https://address-to-route-traffic-to"
Environment="GATEWAY_TIMEOUT_SECS=180"
Environment="ALLOWED_HTTP_VERBS=GET;POST;PUT;DELETE"
Environment="VERBOSE_LOGGING=0"

Restart=on-failure
RestartSec=5s

ExecStart=/opt/mutualTLS/mutualTLS-proxy

[Install]
WantedBy=multi-user.target
```


(See [Environment Variables](#environment-variables) section at the end of the list for detailed descriptions of environment variables.)

3. Put trusted client certificates into `/opt/mutualTLS/clientCAs` (according to example config above.).

4. Execute `sudo systemctl enable mutualTLS-proxy.service` to enable service to auto-start after server reboots.

5. Execute `sudo systemctl restart mutualTLS-proxy.service` to start the service.

---

#### Environment Variables:

All variables are checked when the application starts. If any of them is missing or invalid, the error is logged and the application exits with code `1` before accepting traffic.

**SERVE_ADDR:** Application host address. Use `:443` to accept traffic from default HTTPS port. Empty means `:443`.

**PATH_SERVER_KEY_FILE:** Path of the server's private key.

**PATH_SERVER_CERT_FILE:** Path of the server's certificate file.

**DIR_CLIENT_CA_FILES:** Root path of the trusted client CAs. Subdirectories are searched too. Every file must contain at least one PEM certificate, and at least one file must exist.

**ROUTE_BASE_ADDR:** Base address to route incoming traffic after TLS termination, such as `https://internal-host` or `https://internal-host/api`. Must start with `http://` or `https://`. The request path and query are appended to it; a trailing `/` is ignored. For `https://` addresses, see [Routing To An HTTPS Server](#routing-to-an-https-server).

**GATEWAY_TIMEOUT_SECS:** Timeout in whole seconds for gateway's http client. `0` means no timeout.

**ALLOWED_HTTP_VERBS:** Semicolon separated list of allowed inbound http verbs, such as `GET;POST`. Spaces and empty entries are ignored, and verbs are matched in upper case. Requests with other verbs get `401`.

**VERBOSE_LOGGING:** Set to `1` to log the subject and issuer of each request's client certificate chain.

---

#### Command-Line Options:

Run without parameters to start the proxy.

| Option | Description |
|---|---|
| `-v`, `--version`, `version` | Show build date, version and source. |
| `-h`, `--help`, `help` | Show help. |
| `-hr` | Show help without terminal styling. |

Any other parameter prints a help prompt and exits with code `1`.

On `SIGINT` or `SIGTERM` (such as `systemctl stop`), the proxy stops accepting connections and gives in-flight requests up to 10 seconds to finish before exiting.

---

#### Reading Application Logs:

`sudo journalctl -u mutualTLS-proxy -f`

Additionally, file system logs are available at: `/var/log/mutualTLS-proxy`, in one folder per day.

---

#### Adding New Client Certificates To Trust Store

**Note:** Trusted client CAs are expected to be in directory defined by `DIR_CLIENT_CA_FILES` environment variable. 

1. Assuming new client's name is `clientX` and you are adding the certificate in the year `2024`, you should create a new folder named `2024_clientX`.

2. Put client CAs under `/opt/mutualTLS/clientCAs/2024_clientX`.

3. Restart **mutualTLS-proxy** service by executing: `sudo systemctl restart mutualTLS-proxy.service`

---

#### Routing To An HTTPS Server

**mutualTLS-proxy** can route traffic to a server that uses TLS (without client certificates) by setting `ROUTE_BASE_ADDR` to an `https://` address. The proxy verifies that server's certificate like any HTTPS client, so:

1. **The server's certificate must be trusted by the operating system.** Certificates from public CAs (such as Let's Encrypt) work as they are. For a certificate issued by an internal or private CA, install that CA on the proxy's server. On `Ubuntu Server 22.04`:

    ```
    sudo cp internal-ca.crt /usr/local/share/ca-certificates/
    sudo update-ca-certificates
    sudo systemctl restart mutualTLS-proxy.service
    ```

    Alternatively, on Linux, point the proxy at the CA with `Environment="SSL_CERT_FILE=/path/to/internal-ca.crt"` (or `SSL_CERT_DIR` for a directory) in the service file. Note that these replace the system's CA bundle file and CA directories rather than adding to them, so installing the CA with `update-ca-certificates` is the safer choice.

2. **The host in `ROUTE_BASE_ADDR` must match the certificate.** It must be one of the names, or IP addresses, in the certificate's subject alternative names. Routing to `https://10.0.0.5` only works if the certificate lists that IP address.

If either requirement is not met, clients get `500` with `{"message":"internal error"}`, and the logs show an error such as:

```
error executing http request: Get "https://internal-host/...": tls: failed to verify certificate: x509: certificate signed by unknown authority
```

`x509: certificate is valid for ..., not ...` means the host name does not match, and `x509: cannot validate certificate for ... because it doesn't contain any IP SANs` means `ROUTE_BASE_ADDR` uses an IP address that the certificate does not list.
