# Post-Quantum TLS

Hybrid key exchange combines ML-KEM with an elliptic curve to protect
recorded traffic from future quantum decryption. Configure it where TAS
HTTPS terminates: Nginx or Gunicorn.

## Requirements

- OpenSSL 3.5 or newer in the TLS server and clients (`openssl version`).
- For Gunicorn, check the version of OpenSSL that Python uses; see [below](#gunicorn).
- Clients that support the selected hybrid group. See the
  [TAS Agent guide](https://github.com/TEE-Attestation/tas_agent/blob/main/docs/POST_QUANTUM_TLS.md).

OpenSSL 3.5 offers `X25519MLKEM768` by default but also allows classical
clients. Enforce both TLS 1.3 and hybrid groups. A group restriction alone
still allows classical key exchange over TLS 1.2.

## Nginx

In the TAS `server` block:

```nginx
ssl_protocols  TLSv1.3;
ssl_ecdh_curve X25519MLKEM768;
```

For ML-KEM-1024, substitute `SecP384r1MLKEM1024`. The agent does not offer
this group by default; apply its
[optional configuration](https://github.com/TEE-Attestation/tas_agent/blob/main/docs/POST_QUANTUM_TLS.md#configure-the-agent-optional).

Log `$ssl_protocol` and `$ssl_curve` in Nginx's `log_format` to confirm
`TLSv1.3` and `X25519MLKEM768` (or `SecP384r1MLKEM1024`).

## Gunicorn

Gunicorn supports direct HTTPS, but its
[deployment guide](https://github.com/benoitc/gunicorn/blob/23.0.0/docs/source/deploy.rst)
recommends a reverse proxy. If Nginx terminates TLS, configure post-quantum
TLS there. A local HTTP connection or Unix socket adds no TLS protection;
protect any upstream network hop separately.

This configuration needs Gunicorn 21.0+ and Python linked to OpenSSL 3.5+.
In Gunicorn's environment, run:

```bash
python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
```

Save the [OpenSSL configuration below](#openssl-configuration) as
`config/openssl.cnf`. Save this TLS 1.3 hook as `gunicorn.conf.py`:

```python
import ssl


def ssl_context(conf, default_ssl_context_factory):
    ctx = default_ssl_context_factory()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx
```

Run from the configured TAS server directory with its certificate and
private key:

```bash
OPENSSL_CONF="$PWD/config/openssl.cnf" python3 -m gunicorn -c gunicorn.conf.py \
  --certfile config/cert.pem --keyfile config/tas_server.key \
  -b 0.0.0.0:5000 app:app
```

Gunicorn runs the hook on each connection. Check the handshake, not just
startup, [as shown below](#check-the-connection).

## OpenSSL Configuration

Use this file for direct Gunicorn TLS or the agent's optional strict mode.
Nginx uses the directives above instead.

```ini
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = tls_sect

[tls_sect]
# Hybrid groups only. For CNSA 2.0 only, use:
#   Groups = SecP384r1MLKEM1024
Groups = X25519MLKEM768:SecP384r1MLKEM1024
# TLS 1.3 only.
Protocol = -ALL, TLSv1.3
```

OpenSSL deprecates `Protocol`; repeat the connection checks after upgrades.
This file replaces system settings for OpenSSL in the process. To keep
system settings, such as FIPS providers, replace the first line with an
`.include`. Put no settings between it and `[openssl_init]`:

```ini
.include /etc/ssl/openssl.cnf

[openssl_init]
ssl_conf = ssl_sect
```

Fedora and RHEL use `/etc/pki/tls/openssl.cnf`. The included file must set
`openssl_conf = openssl_init`.

## Check the Connection

From an OpenSSL 3.5+ client, replace the example endpoint and CA path:

```bash
openssl s_client -connect tas.example.com:5000 \
  -CAfile /etc/tas_agent/root_cert.pem -brief </dev/null
```

For post-quantum TLS, expect:

```text
Protocol version: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
```

For ML-KEM-1024, add `-groups SecP384r1MLKEM1024`; expect
`Negotiated TLS1.3 group: SecP384r1MLKEM1024`.

The strict server must reject `-groups X25519` (`alert handshake failure`)
and `-tls1_2` (`alert protocol version`).

## Limits

Only key exchange becomes post-quantum; certificates and handshake
signatures remain classical. TAS still uses the agent's temporary
RSA-2048 key to protect the secret's AES key.

Inbound TLS settings do not configure TAS-to-KMS TLS or change CTM key
wrapping. Protect each network hop separately. This is not a claim of
CNSA 2.0 compliance.
