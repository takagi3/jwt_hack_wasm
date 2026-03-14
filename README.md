# JWT Hack WASM

A JWT security testing tool that runs entirely in the browser. Built with Go WebAssembly, it works completely client-side with no server required.

## Features

### Decode
Paste a JWT token to view its Header, Payload, and Signature. Nested JSON is displayed in a hierarchical table for readability. Timestamps such as `iat` and `exp` are automatically converted to human-readable dates.

### Dictionary Attack
Brute-force the HMAC signing secret key using a dictionary file (`.txt`). Supported algorithms:
- HS256
- HS384
- HS512

### Tamper & Re-sign
After a successful crack, edit payload fields via the form and generate a new JWT re-signed with the discovered secret key.

## Build

Requires Go 1.25+.

```sh
GOOS=js GOARCH=wasm go build -o main.wasm
```

`wasm_exec.js` is included with the Go SDK. If you don't have it yet, copy it with:

```sh
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" .
```

## Deploy

Simply serve the following 3 files from a web server:

```
index.html
main.wasm
wasm_exec.js
```

## License

MIT
