// QuantumShield SDK — ML-DSA-65 키쌍 생성 + KeyStore 암호화 저장/복원
//
// @noble/post-quantum 라이브러리 사용 (NIST FIPS 204 준수)
// ML-DSA-65: PublicKey=1952B, PrivateKey=4032B, Signature=3309B

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ethers } from "ethers";
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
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

// === KeyStore: AES-256-GCM 암호화 저장/복원 ===

export interface KeyStoreData {
  version: 1;
  crypto: {
    cipher: "aes-256-gcm";
    kdf: "scrypt";
    kdfParams: {
      n: number;
      r: number;
      p: number;
      dkLen: number;
      salt: string; // hex
    };
    cipherParams: {
      iv: string; // hex
    };
    cipherText: string; // hex
    authTag: string;    // hex
  };
  addresses: {
    ecdsa: string;         // 0x... checksum address
    mldsaPubKeyHex: string; // 0x... ML-DSA public key hex
  };
}

const SCRYPT_N = 131072; // 2^17
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_DKLEN = 32; // AES-256
const IV_BYTES = 12;     // GCM nonce

/**
 * QuantumShield 키셋을 AES-256-GCM으로 암호화한 JSON 객체로 내보내기
 *
 * 평문: ECDSA 개인키(32B) + ML-DSA 개인키(4032B) = 4064B
 * KDF: scrypt (N=131072, r=8, p=1) → 256-bit AES 키 도출
 *
 * @param keySet generateKeySet()이 반환한 키셋
 * @param password 암호화 패스워드
 * @returns 암호화된 KeyStore JSON 객체
 */
export function exportKeyStore(keySet: QuantumShieldKeySet, password: string): KeyStoreData {
  if (!password || password.length === 0) {
    throw new Error("Password must not be empty");
  }

  // ECDSA 개인키 추출 (32 bytes)
  const ecdsaPrivKeyHex = (keySet.ecdsaWallet as ethers.Wallet).privateKey;
  const ecdsaPrivKey = ethers.getBytes(ecdsaPrivKeyHex); // 32 bytes

  // 평문: ECDSA(32B) || ML-DSA(4032B) = 4064B
  const plaintext = new Uint8Array(ecdsaPrivKey.length + keySet.mldsaKeyPair.secretKey.length);
  plaintext.set(ecdsaPrivKey, 0);
  plaintext.set(keySet.mldsaKeyPair.secretKey, ecdsaPrivKey.length);

  // KDF: scrypt → 32-byte AES key
  const salt = randomBytes(32);
  const derivedKey = scryptSync(
    Buffer.from(password, "utf-8"),
    salt,
    SCRYPT_DKLEN,
    { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: 256 * 1024 * 1024 },
  );

  // AES-256-GCM 암호화
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", derivedKey, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    version: 1,
    crypto: {
      cipher: "aes-256-gcm",
      kdf: "scrypt",
      kdfParams: {
        n: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
        dkLen: SCRYPT_DKLEN,
        salt: salt.toString("hex"),
      },
      cipherParams: {
        iv: iv.toString("hex"),
      },
      cipherText: encrypted.toString("hex"),
      authTag: authTag.toString("hex"),
    },
    addresses: {
      ecdsa: keySet.ecdsaAddress,
      mldsaPubKeyHex: keySet.mldsaPubKeyHex,
    },
  };
}

/**
 * 암호화된 KeyStore JSON에서 QuantumShieldKeySet 복원
 *
 * @param keyStore exportKeyStore()이 반환한 JSON 객체
 * @param password 암호화 시 사용한 패스워드
 * @returns 복원된 QuantumShieldKeySet
 * @throws 패스워드 불일치 또는 데이터 손상 시 에러
 */
export function importKeyStore(keyStore: KeyStoreData, password: string): QuantumShieldKeySet {
  if (keyStore.version !== 1) {
    throw new Error(`Unsupported keystore version: ${keyStore.version}`);
  }

  const { kdfParams, cipherParams, cipherText, authTag } = keyStore.crypto;

  // KDF: scrypt → 32-byte AES key
  const salt = Buffer.from(kdfParams.salt, "hex");
  const derivedKey = scryptSync(
    Buffer.from(password, "utf-8"),
    salt,
    kdfParams.dkLen,
    { N: kdfParams.n, r: kdfParams.r, p: kdfParams.p, maxmem: 256 * 1024 * 1024 },
  );

  // AES-256-GCM 복호화
  const iv = Buffer.from(cipherParams.iv, "hex");
  const decipher = createDecipheriv("aes-256-gcm", derivedKey, iv);
  decipher.setAuthTag(Buffer.from(authTag, "hex"));

  let plaintext: Buffer;
  try {
    plaintext = Buffer.concat([
      decipher.update(Buffer.from(cipherText, "hex")),
      decipher.final(),
    ]);
  } catch {
    throw new Error("Decryption failed: wrong password or corrupted keystore");
  }

  // 평문 길이 검증: ECDSA(32B) + ML-DSA(4032B) = 4064B
  const expectedLen = 32 + MLDSA_PRIVKEY_SIZE;
  if (plaintext.length !== expectedLen) {
    throw new Error(`Invalid plaintext length: expected ${expectedLen}, got ${plaintext.length}`);
  }

  // 키 분리
  const ecdsaPrivKey = plaintext.subarray(0, 32);
  const mldsaSecretKey = new Uint8Array(plaintext.subarray(32));

  // ECDSA 지갑 복원
  const ecdsaWallet = new ethers.Wallet(ethers.hexlify(ecdsaPrivKey));

  // 주소 일치 검증
  if (ecdsaWallet.address !== keyStore.addresses.ecdsa) {
    throw new Error(
      `ECDSA address mismatch: decrypted=${ecdsaWallet.address}, expected=${keyStore.addresses.ecdsa}`,
    );
  }

  // ML-DSA 공개키 복원 (비밀키에서 유도 불가 — keyStore.addresses에서 가져옴)
  const mldsaPubKey = ethers.getBytes(keyStore.addresses.mldsaPubKeyHex);
  if (mldsaPubKey.length !== MLDSA_PUBKEY_SIZE) {
    throw new Error(`ML-DSA pubkey size mismatch: expected ${MLDSA_PUBKEY_SIZE}, got ${mldsaPubKey.length}`);
  }

  // ML-DSA 키쌍 무결성 검증: 서명 후 검증
  const testMsg = new Uint8Array(32);
  testMsg[0] = 0x42;
  const testSig = ml_dsa65.sign(testMsg, mldsaSecretKey);
  if (!ml_dsa65.verify(testSig, testMsg, mldsaPubKey)) {
    throw new Error("ML-DSA key pair integrity check failed: secret key does not match stored public key");
  }

  return {
    ecdsaWallet,
    mldsaKeyPair: {
      publicKey: mldsaPubKey,
      secretKey: mldsaSecretKey,
    },
    ecdsaAddress: ecdsaWallet.address,
    mldsaPubKeyHex: keyStore.addresses.mldsaPubKeyHex,
  };
}
