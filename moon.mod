name = "moonbitstack/moonhttp"

version = "0.20.0"

readme = "README.md"

repository = "https://github.com/moonbitstack/moonhttp"

license = "Apache-2.0"

keywords = [
  "http",
  "http1",
  "http2",
  "http3",
  "hpack",
  "qpack",
  "huffman",
  "websocket",
  "ws",
  "deflate",
  "compression",
  "permessage-deflate",
  "sse",
  "server-sent-events",
  "eventsource",
  "multipart",
  "form",
  "urlencoded",
  "cookie",
  "cookies",
  "etag",
  "conditional-requests",
  "range-requests",
  "cache-control",
  "caching",
  "headers",
  "h2c",
  "upgrade",
  "protocol",
  "sans-io",
  "rfc9110",
  "rfc9111",
  "rfc9112",
  "rfc9113",
  "rfc9114",
  "rfc7541",
  "rfc9204",
  "rfc1951",
  "rfc6455",
  "rfc7692",
  "rfc9220",
  "rfc8441",
  "rfc6265",
  "hyper",
  "h2",
  "quiche",
  "sfv",
  "structured-fields",
  "rfc8941",
  "rfc9651",
  "rfc9218",
  "extensible-priorities",
  "rfc9297",
  "webtransport",
  "capsule",
  "rfc9421",
  "message-signatures",
  "rfc9530",
  "digest-fields",
  "rfc9211",
  "cache-status",
  "rfc9457",
  "problem-details",
  "rfc6265bis",
  "rfc8297",
  "early-hints",
  "rapid-reset",
  "content-negotiation",
]

description = "HTTP formats for MoonBit with no I/O: HTTP/1 to HTTP/3, WebSocket, SSE and multipart."

import {
  "moonbitstack/moonvar@0.6.0",
  "moonbitstack/moondate@0.5.0",
  "moonbitstack/mooncrypt@0.9.0",
  "moonbitstack/moonbase@0.9.0",
  "moonbitstack/moonmime@0.5.0",
  "moonbitstack/moonurl@0.5.0",
  "moonbitstack/moonzip@0.9.0",
  "moonbitstack/moonknob@0.5.0",
  "moonbitstack/moonward@0.5.0",
  "moonbitstack/moonjson@0.8.0",
  "moonbitlang/async@0.22.11",
}

source = "src"
