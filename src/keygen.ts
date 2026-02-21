// QuantumShield SDK — ML-DSA-65 키쌍 생성
//
// @noble/post-quantum 라이브러리 사용 (NIST FIPS 204 준수)
// ML-DSA-65: PublicKey=1952B, PrivateKey=4032B, Signature=3309B

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ethers } from "ethers";
import { MLDSA_PUBKEY_SIZE, MLDSA_PRIVKEY_SIZE, MLDSA_SIG_SIZE } from "./constants.js";

export interface MLDSAKeyPair {
  publicKey: Uint8Array;   // 1952 bytes
  secretKey: Uint8Array;   // 4032 bytes
}

export interface QuantumShieldKeySet {
  ecdsaWallet: ethers.Wallet | ethers.HDNodeWallet; // ECDSA 키쌍 (secp256k1)
  mldsaKeyPair: MLDSAKeyPair;      // ML-DSA-65 키쌍
  ecdsaAddress: string;             // ECDSA 주소
  mldsaPubKeyHex: string;           // ML-DSA 공개키 hex
}

/**
 * ML-DSA-65 키쌍 생성
 * @returns publicKey (1952B) + secretKey (4032B)
 */
export function generateMLDSAKeyPair(): MLDSAKeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen();

  if (publicKey.length !== MLDSA_PUBKEY_SIZE) {
    throw new Error(`ML-DSA pubkey size mismatch: expected ${MLDSA_PUBKEY_SIZE}, got ${publicKey.length}`);
  }
  if (secretKey.length !== MLDSA_PRIVKEY_SIZE) {
    throw new Error(`ML-DSA privkey size mismatch: expected ${MLDSA_PRIVKEY_SIZE}, got ${secretKey.length}`);
  }

  return { publicKey, secretKey };
}

/**
 * ML-DSA-65 서명 생성
 * @param secretKey ML-DSA 비밀키 (4032B)
 * @param message 서명할 메시지 (임의 길이)
 * @returns 서명 (3309B)
 */
export function signMLDSA(secretKey: Uint8Array, message: Uint8Array): Uint8Array {
  const sig = ml_dsa65.sign(message, secretKey);

  if (sig.length !== MLDSA_SIG_SIZE) {
    throw new Error(`ML-DSA sig size mismatch: expected ${MLDSA_SIG_SIZE}, got ${sig.length}`);
  }

  return sig;
}

/**
 * ML-DSA-65 서명 검증
 * @param publicKey ML-DSA 공개키 (1952B)
 * @param message 서명된 메시지
 * @param signature 서명 (3309B)
 * @returns 유효 여부
 */
export function verifyMLDSA(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  return ml_dsa65.verify(signature, message, publicKey);
}

/**
 * QuantumShield 전체 키셋 생성 (ECDSA + ML-DSA)
 * @param ecdsaPrivateKey 기존 ECDSA 키 (선택). 미지정 시 새로 생성
 * @returns ECDSA 지갑 + ML-DSA 키쌍
 */
export function generateKeySet(ecdsaPrivateKey?: string): QuantumShieldKeySet {
  const ecdsaWallet = ecdsaPrivateKey
    ? new ethers.Wallet(ecdsaPrivateKey)
    : ethers.Wallet.createRandom();

  const mldsaKeyPair = generateMLDSAKeyPair();

  return {
    ecdsaWallet,
    mldsaKeyPair,
    ecdsaAddress: ecdsaWallet.address,
    mldsaPubKeyHex: ethers.hexlify(mldsaKeyPair.publicKey),
  };
}
