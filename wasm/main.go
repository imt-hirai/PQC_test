//go:build js && wasm

// ブラウザで動く WASM。パスワード由来のシードから ML-DSA の公開鍵・署名を作る。
// パスワードもシードもサーバーには送られない。
package main

import (
	"syscall/js"

	"pqc-login-demo/internal/pq"
)

func argBytes(v js.Value) []byte {
	b := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func toJS(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

func result(data []byte, err error) any {
	o := js.Global().Get("Object").New()
	if err != nil {
		o.Set("error", err.Error())
		return o
	}
	o.Set("data", toJS(data))
	return o
}

func main() {
	// pqInfo() -> {algorithm, publicKeySize, signatureSize}
	js.Global().Set("pqInfo", js.FuncOf(func(this js.Value, args []js.Value) any {
		name, pk, sig := pq.Info()
		return map[string]any{"algorithm": name, "publicKeySize": pk, "signatureSize": sig}
	}))
	// pqPublicKey(seed) -> {data|error}
	js.Global().Set("pqPublicKey", js.FuncOf(func(this js.Value, args []js.Value) any {
		return result(pq.PublicKeyFromSeed(argBytes(args[0])))
	}))
	// pqSign(seed, username, nonce) -> {data|error}
	js.Global().Set("pqSign", js.FuncOf(func(this js.Value, args []js.Value) any {
		msg := pq.Message(args[1].String(), argBytes(args[2]))
		return result(pq.Sign(argBytes(args[0]), msg))
	}))
	select {} // 関数を呼べるよう常駐
}
