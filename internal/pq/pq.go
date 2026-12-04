// Package pq は ML-DSA (FIPS 204) による署名ログインの共通処理。
// サーバー(ネイティブ)とブラウザ(WASM)の両方から使い、同じコードで鍵生成・署名・検証する。
package pq

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
)

// Context は署名の用途を固定する (別用途の署名の流用を防ぐ)。
const Context = "pqc-login-demo/login/v1"

// SeedSize は ML-DSA 秘密鍵(シード)のバイト数。パスワードから導出した32バイトをそのまま使う。
const SeedSize = mldsa.PrivateKeySize

// Params は使用するパラメータセット。ML-DSA-65 (NIST セキュリティカテゴリ3)。
func Params() mldsa.Parameters { return mldsa.MLDSA65() }

// Info はアルゴリズム名と鍵・署名サイズ (バイト) を返す。
func Info() (name string, publicKeySize, signatureSize int) {
	p := Params()
	return p.String(), p.PublicKeySize(), p.SignatureSize()
}

// Message は署名対象のメッセージ。ユーザー名とサーバーが出したnonceに束縛する。
func Message(username string, nonce []byte) []byte {
	return []byte("pqc-login-demo|login|" + username + "|" + base64.StdEncoding.EncodeToString(nonce))
}

// PublicKeyFromSeed はシードから公開鍵を作る (登録時にクライアントが使う)。
func PublicKeyFromSeed(seed []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(Params(), seed)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey().Bytes(), nil
}

// Sign はシードから秘密鍵を復元してメッセージに署名する (ログイン時にクライアントが使う)。
func Sign(seed, msg []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(Params(), seed)
	if err != nil {
		return nil, err
	}
	return sk.Sign(nil, msg, &mldsa.Options{Context: Context})
}

// CheckPublicKey は公開鍵の形式を検証する (登録時にサーバーが使う)。
func CheckPublicKey(pub []byte) error {
	if len(pub) != Params().PublicKeySize() {
		return errors.New("公開鍵のサイズが不正です")
	}
	_, err := mldsa.NewPublicKey(Params(), pub)
	return err
}

// Verify は署名を検証する (ログイン時にサーバーが使う)。
func Verify(pub, msg, sig []byte) error {
	pk, err := mldsa.NewPublicKey(Params(), pub)
	if err != nil {
		return err
	}
	return mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: Context})
}
