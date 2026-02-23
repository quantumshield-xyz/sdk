// QuantumShield SDK — KeyStore 암호화 저장/복원 테스트

import { describe, it, expect } from "vitest";
import { ethers } from "ethers";
import {
  generateKeySet,
  exportKeyStore,
  importKeyStore,
  signMLDSA,
  verifyMLDSA,
} from "../src/keygen.js";
import type { KeyStoreData } from "../src/keygen.js";
import { MLDSA_PUBKEY_SIZE, MLDSA_PRIVKEY_SIZE, MLDSA_SIG_SIZE } from "../src/constants.js";

describe("KeyStore Export/Import", () => {
  const PASSWORD = "test-password-2024!";

  it("should roundtrip export → import with correct key sizes", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    expect(restored.mldsaKeyPair.publicKey.length).toBe(MLDSA_PUBKEY_SIZE);
    expect(restored.mldsaKeyPair.secretKey.length).toBe(MLDSA_PRIVKEY_SIZE);
    expect(restored.ecdsaAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
  });

  it("should preserve ECDSA address after roundtrip", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    expect(restored.ecdsaAddress).toBe(keySet.ecdsaAddress);
  });

  it("should preserve ECDSA private key after roundtrip", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    const origPk = (keySet.ecdsaWallet as ethers.Wallet).privateKey;
    const restoredPk = (restored.ecdsaWallet as ethers.Wallet).privateKey;
    expect(restoredPk).toBe(origPk);
  });

  it("should preserve ML-DSA keys after roundtrip", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    expect(ethers.hexlify(restored.mldsaKeyPair.publicKey)).toBe(
      ethers.hexlify(keySet.mldsaKeyPair.publicKey),
    );
    expect(ethers.hexlify(restored.mldsaKeyPair.secretKey)).toBe(
      ethers.hexlify(keySet.mldsaKeyPair.secretKey),
    );
  });

  it("should preserve mldsaPubKeyHex after roundtrip", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    expect(restored.mldsaPubKeyHex).toBe(keySet.mldsaPubKeyHex);
  });

  it("restored ML-DSA keys should produce valid signatures", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    const message = ethers.getBytes(ethers.keccak256("0xdeadbeef"));
    const sig = signMLDSA(restored.mldsaKeyPair.secretKey, message);
    expect(sig.length).toBe(MLDSA_SIG_SIZE);

    const valid = verifyMLDSA(restored.mldsaKeyPair.publicKey, message, sig);
    expect(valid).toBe(true);
  });

  it("should reject wrong password", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);

    expect(() => importKeyStore(keyStore, "wrong-password")).toThrow(
      "Decryption failed: wrong password or corrupted keystore",
    );
  });

  it("should reject empty password on export", () => {
    const keySet = generateKeySet();
    expect(() => exportKeyStore(keySet, "")).toThrow("Password must not be empty");
  });

  it("should reject corrupted cipherText", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);

    // Corrupt the ciphertext
    const corrupted: KeyStoreData = {
      ...keyStore,
      crypto: {
        ...keyStore.crypto,
        cipherText: "ff".repeat(keyStore.crypto.cipherText.length / 2),
      },
    };

    expect(() => importKeyStore(corrupted, PASSWORD)).toThrow();
  });

  it("should reject corrupted authTag", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);

    const corrupted: KeyStoreData = {
      ...keyStore,
      crypto: {
        ...keyStore.crypto,
        authTag: "00".repeat(16),
      },
    };

    expect(() => importKeyStore(corrupted, PASSWORD)).toThrow();
  });

  it("should produce valid keystore JSON structure", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);

    expect(keyStore.version).toBe(1);
    expect(keyStore.crypto.cipher).toBe("aes-256-gcm");
    expect(keyStore.crypto.kdf).toBe("scrypt");
    expect(keyStore.crypto.kdfParams.n).toBe(131072);
    expect(keyStore.crypto.kdfParams.r).toBe(8);
    expect(keyStore.crypto.kdfParams.p).toBe(1);
    expect(keyStore.crypto.kdfParams.dkLen).toBe(32);
    expect(keyStore.crypto.kdfParams.salt).toMatch(/^[0-9a-f]{64}$/);
    expect(keyStore.crypto.cipherParams.iv).toMatch(/^[0-9a-f]{24}$/); // 12 bytes = 24 hex
    expect(keyStore.crypto.authTag).toMatch(/^[0-9a-f]{32}$/);         // 16 bytes = 32 hex
    expect(keyStore.addresses.ecdsa).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(keyStore.addresses.mldsaPubKeyHex).toMatch(/^0x[0-9a-f]+$/);
  });

  it("should be JSON-serializable for file storage", () => {
    const keySet = generateKeySet();
    const keyStore = exportKeyStore(keySet, PASSWORD);

    const json = JSON.stringify(keyStore);
    const parsed = JSON.parse(json) as KeyStoreData;
    const restored = importKeyStore(parsed, PASSWORD);

    expect(restored.ecdsaAddress).toBe(keySet.ecdsaAddress);
    expect(restored.mldsaPubKeyHex).toBe(keySet.mldsaPubKeyHex);
  });

  it("should produce unique ciphertext for same keyset with different passwords", () => {
    const keySet = generateKeySet();
    const ks1 = exportKeyStore(keySet, "password-1");
    const ks2 = exportKeyStore(keySet, "password-2");

    expect(ks1.crypto.cipherText).not.toBe(ks2.crypto.cipherText);
  });

  it("should produce unique salt and IV per export", () => {
    const keySet = generateKeySet();
    const ks1 = exportKeyStore(keySet, PASSWORD);
    const ks2 = exportKeyStore(keySet, PASSWORD);

    expect(ks1.crypto.kdfParams.salt).not.toBe(ks2.crypto.kdfParams.salt);
    expect(ks1.crypto.cipherParams.iv).not.toBe(ks2.crypto.cipherParams.iv);
  });

  it("should work with imported ECDSA private key", () => {
    const pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const keySet = generateKeySet(pk);
    const keyStore = exportKeyStore(keySet, PASSWORD);
    const restored = importKeyStore(keyStore, PASSWORD);

    expect(restored.ecdsaAddress).toBe("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    expect((restored.ecdsaWallet as ethers.Wallet).privateKey).toBe(pk);
  });
});
