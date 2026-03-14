package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"strings"
	"syscall/js"
)

func decodeJWT(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return `{"error":"no token provided"}`
	}
	token := args[0].String()
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return `{"error":"invalid JWT format: expected 3 parts"}`
	}

	headerJSON, err := base64URLDecode(parts[0])
	if err != nil {
		return fmt.Sprintf(`{"error":"failed to decode header: %s"}`, err)
	}
	payloadJSON, err := base64URLDecode(parts[1])
	if err != nil {
		return fmt.Sprintf(`{"error":"failed to decode payload: %s"}`, err)
	}

	var headerObj interface{}
	if err := json.Unmarshal(headerJSON, &headerObj); err != nil {
		return fmt.Sprintf(`{"error":"failed to parse header JSON: %s"}`, err)
	}
	var payloadObj interface{}
	if err := json.Unmarshal(payloadJSON, &payloadObj); err != nil {
		return fmt.Sprintf(`{"error":"failed to parse payload JSON: %s"}`, err)
	}

	headerPretty, _ := json.MarshalIndent(headerObj, "", "  ")
	payloadPretty, _ := json.MarshalIndent(payloadObj, "", "  ")

	result := map[string]string{
		"header":    string(headerPretty),
		"payload":   string(payloadPretty),
		"signature": parts[2],
	}
	out, _ := json.Marshal(result)
	return string(out)
}

func crackJWT(this js.Value, args []js.Value) interface{} {
	if len(args) < 2 {
		return `{"error":"usage: crackJWT(token, dictLines)"}`
	}
	token := args[0].String()
	dictLines := args[1].String()

	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return `{"error":"invalid JWT format"}`
	}

	// Parse header to get algorithm
	headerJSON, err := base64URLDecode(parts[0])
	if err != nil {
		return fmt.Sprintf(`{"error":"failed to decode header: %s"}`, err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return fmt.Sprintf(`{"error":"failed to parse header: %s"}`, err)
	}

	var newHash func() hash.Hash
	switch header.Alg {
	case "HS256":
		newHash = sha256.New
	case "HS384":
		newHash = sha512.New384
	case "HS512":
		newHash = sha512.New
	default:
		return fmt.Sprintf(`{"error":"unsupported algorithm: %s (only HS256/HS384/HS512)"}`, header.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Sprintf(`{"error":"failed to decode signature: %s"}`, err)
	}

	signingInput := parts[0] + "." + parts[1]
	candidates := strings.Split(dictLines, "\n")
	tried := 0

	for _, secret := range candidates {
		secret = strings.TrimRight(secret, "\r")
		if secret == "" {
			continue
		}
		tried++
		mac := hmac.New(newHash, []byte(secret))
		mac.Write([]byte(signingInput))
		if hmac.Equal(mac.Sum(nil), sigBytes) {
			result := map[string]interface{}{
				"found":  true,
				"secret": secret,
				"tried":  tried,
			}
			out, _ := json.Marshal(result)
			return string(out)
		}
	}

	result := map[string]interface{}{
		"found": false,
		"tried": tried,
	}
	out, _ := json.Marshal(result)
	return string(out)
}

func base64URLDecode(s string) ([]byte, error) {
	// Add padding if needed
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}

func signJWT(this js.Value, args []js.Value) interface{} {
	if len(args) < 3 {
		return `{"error":"usage: signJWT(headerB64, payloadJSON, secret)"}`
	}
	headerB64 := args[0].String()
	payloadJSON := args[1].String()
	secret := args[2].String()

	// Parse header to get algorithm
	headerJSON, err := base64URLDecode(headerB64)
	if err != nil {
		return fmt.Sprintf(`{"error":"failed to decode header: %s"}`, err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return fmt.Sprintf(`{"error":"failed to parse header: %s"}`, err)
	}

	var newHash func() hash.Hash
	switch header.Alg {
	case "HS256":
		newHash = sha256.New
	case "HS384":
		newHash = sha512.New384
	case "HS512":
		newHash = sha512.New
	default:
		return fmt.Sprintf(`{"error":"unsupported algorithm: %s"}`, header.Alg)
	}

	// Encode payload to Base64URL
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))

	// Sign
	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(newHash, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sig
}

func main() {
	js.Global().Set("decodeJWT", js.FuncOf(decodeJWT))
	js.Global().Set("crackJWT", js.FuncOf(crackJWT))
	js.Global().Set("signJWT", js.FuncOf(signJWT))
	// Block forever to keep Go runtime alive
	select {}
}
