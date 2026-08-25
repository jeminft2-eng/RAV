# RAV — Universal Config & Single Subscription Manager

RAV is a redesigned single-subscription panel built around a unified configuration model.

## Supported configuration families

- VLESS: WS, XHTTP packet-up, XHTTP stream-up, XHTTP stream-one, TCP, gRPC
- VLESS Reality: TCP, XHTTP, gRPC
- VMess: WS, XHTTP packet-up, XHTTP stream-up, TCP, gRPC
- Trojan: WS, XHTTP packet-up, XHTTP stream-up, TCP, gRPC
- Shadowsocks: TCP, WebSocket
- Telegram MTProto
- WireGuard / AmneziaWG external endpoint configuration

## Single subscription

RAV maintains exactly one subscription. Every local configuration is assigned to it automatically.
The subscription URL can be regenerated from the dashboard.

Configurations that require a public TCP endpoint (TCP, gRPC and Reality) are kept out of the public subscription until an endpoint is available. On Railway, if `.bot_tcp_proxy_token` is configured through the existing Bot TCP Proxy module, RAV can automatically create a TCP proxy for these configurations.

## Runtime

- WebSocket and XHTTP traffic is reverse-proxied through RAV to a local Xray runtime.
- TCP/gRPC/Reality use Xray on a dedicated local port and can be exposed through a Railway TCP proxy.
- MTProto uses the existing native MTProto implementation and public TCP proxy support.
- WireGuard is an external endpoint configuration; RAV does not pretend to be a WireGuard kernel server.

## Validation performed

- Python compilation: passed
- JavaScript syntax check: passed
- Main module import: passed
- All 22 non-MTProto configuration families generated successfully in a direct creation test
- ZIP integrity checked

## Deployment notes

RAV downloads the Xray binary on first startup if it is not already present. For TCP/Reality/gRPC public exposure on Railway, configure the existing Railway TCP proxy credentials/environment used by `bottokentcpproxy.py`.
