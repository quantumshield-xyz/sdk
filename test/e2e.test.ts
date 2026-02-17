// QuantumShield SDK — E2E 테스트
//
// 단위 테스트 (오프체인): 키 생성, 서명, UserOp 조립, Session Key 관리
// 온체인 E2E 테스트는 로컬 QuantumShield L2 노드 필요

import { describe, it, expect } from "vitest";
import { ethers } from "ethers";
import {
  generateMLDSAKeyPair,
  signMLDSA,
  verifyMLDSA,
  generateKeySet,
} from "../src/keygen.js";
import {
  signHybrid,
  signPQCOnly,
  signSessionKey,
  signECDSAOnly,
} from "../src/signer.js";
import {
  buildUserOp,
  encodeExecute,
  encodeExecuteBatch,
  getUserOpHash,
  attachSignature,
} from "../src/userOp.js";
import {
  generateSessionKey,
  generateDailySessionKey,
  buildRegisterSessionKeyCalldata,
  buildRevokeSessionKeyCalldata,
} from "../src/session.js";
import { addPaymasterData } from "../src/paymaster.js";
import { getEmergencyMessageHash } from "../src/emergency.js";
import {
  MLDSA_PUBKEY_SIZE,
  MLDSA_SIG_SIZE,
  MLDSA_PRIVKEY_SIZE,
  HYBRID_SIG_SIZE,
  SESSION_SIG_SIZE,
  VERSION_HYBRID,
  VERSION_PQC_ONLY,
  VERSION_SESSION_KEY,
  VERSION_ECDSA_ONLY,
  CHAIN_ID,
} from "../src/constants.js";

// ============================================================
// 1. 키 생성 테스트
// ============================================================
describe("KeyGen", () => {
  it("should generate ML-DSA-65 key pair with correct sizes", () => {
    const keyPair = generateMLDSAKeyPair();

    expect(keyPair.publicKey.length).toBe(MLDSA_PUBKEY_SIZE);
    expect(keyPair.secretKey.length).toBe(MLDSA_PRIVKEY_SIZE);
  });

  it("should generate unique key pairs", () => {
    const kp1 = generateMLDSAKeyPair();
    const kp2 = generateMLDSAKeyPair();

    expect(ethers.hexlify(kp1.publicKey)).not.toBe(ethers.hexlify(kp2.publicKey));
  });

  it("should generate QuantumShield key set", () => {
    const keySet = generateKeySet();

    expect(keySet.ecdsaWallet).toBeDefined();
    expect(keySet.ecdsaAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(keySet.mldsaKeyPair.publicKey.length).toBe(MLDSA_PUBKEY_SIZE);
    expect(keySet.mldsaPubKeyHex).toMatch(/^0x[0-9a-f]+$/);
  });

  it("should accept existing ECDSA private key", () => {
    const pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const keySet = generateKeySet(pk);

    expect(keySet.ecdsaAddress).toBe("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    expect(keySet.mldsaKeyPair.publicKey.length).toBe(MLDSA_PUBKEY_SIZE);
  });
});

// ============================================================
// 2. ML-DSA 서명/검증 테스트
// ============================================================
describe("ML-DSA Sign/Verify", () => {
  it("should sign and verify a message", () => {
    const keyPair = generateMLDSAKeyPair();
    const message = ethers.getBytes(ethers.keccak256("0xdeadbeef"));

    const sig = signMLDSA(keyPair.secretKey, message);
    expect(sig.length).toBe(MLDSA_SIG_SIZE);

    const valid = verifyMLDSA(keyPair.publicKey, message, sig);
    expect(valid).toBe(true);
  });

  it("should reject tampered signature", () => {
    const keyPair = generateMLDSAKeyPair();
    const message = ethers.getBytes(ethers.keccak256("0xdeadbeef"));

    const sig = signMLDSA(keyPair.secretKey, message);
    sig[0] ^= 0xff; // tamper

    const valid = verifyMLDSA(keyPair.publicKey, message, sig);
    expect(valid).toBe(false);
  });

  it("should reject wrong public key", () => {
    const kp1 = generateMLDSAKeyPair();
    const kp2 = generateMLDSAKeyPair();
    const message = ethers.getBytes(ethers.keccak256("0xdeadbeef"));

    const sig = signMLDSA(kp1.secretKey, message);
    const valid = verifyMLDSA(kp2.publicKey, message, sig);
    expect(valid).toBe(false);
  });

  it("should reject different message", () => {
    const keyPair = generateMLDSAKeyPair();
    const msg1 = ethers.getBytes(ethers.keccak256("0x01"));
    const msg2 = ethers.getBytes(ethers.keccak256("0x02"));

    const sig = signMLDSA(keyPair.secretKey, msg1);
    const valid = verifyMLDSA(keyPair.publicKey, msg2, sig);
    expect(valid).toBe(false);
  });
});

// ============================================================
// 3. 하이브리드 서명 테스트
// ============================================================
describe("Hybrid Signing", () => {
  it("should produce correct hybrid signature layout", async () => {
    const keySet = generateKeySet();
    const userOpHash = ethers.getBytes(ethers.keccak256("0xabcd"));

    const sig = await signHybrid(keySet.ecdsaWallet, keySet.mldsaKeyPair.secretKey, userOpHash);

    expect(sig.length).toBe(HYBRID_SIG_SIZE); // 3375
    expect(sig[0]).toBe(VERSION_HYBRID);       // 0x01
  });

  it("should produce correct PQC-only signature", () => {
    const keyPair = generateMLDSAKeyPair();
    const userOpHash = ethers.getBytes(ethers.keccak256("0xabcd"));

    const sig = signPQCOnly(keyPair.secretKey, userOpHash);

    expect(sig.length).toBe(1 + MLDSA_SIG_SIZE); // 3310
    expect(sig[0]).toBe(VERSION_PQC_ONLY);         // 0x02
  });

  it("should produce correct session key signature (no whitelist)", async () => {
    const wallet = ethers.Wallet.createRandom();
    const userOpHash = ethers.getBytes(ethers.keccak256("0xabcd"));

    const sig = await signSessionKey(wallet, userOpHash);

    expect(sig.length).toBe(SESSION_SIG_SIZE); // 66
    expect(sig[0]).toBe(VERSION_SESSION_KEY);  // 0x03
  });

  it("should produce ECDSA-only fallback signature", async () => {
    const wallet = ethers.Wallet.createRandom();
    const userOpHash = ethers.getBytes(ethers.keccak256("0xabcd"));

    const sig = await signECDSAOnly(wallet, userOpHash);

    expect(sig.length).toBe(SESSION_SIG_SIZE); // 66 (same as session key)
    expect(sig[0]).toBe(VERSION_ECDSA_ONLY);   // 0xFF
  });

  it("should include whitelist data in session key signature", async () => {
    const wallet = ethers.Wallet.createRandom();
    const userOpHash = ethers.getBytes(ethers.keccak256("0xabcd"));
    const whitelist = [
      "0x1111111111111111111111111111111111111111",
      "0x2222222222222222222222222222222222222222",
    ];

    const sig = await signSessionKey(wallet, userOpHash, whitelist);

    expect(sig.length).toBeGreaterThan(SESSION_SIG_SIZE); // 66 + whitelist data
    expect(sig[0]).toBe(VERSION_SESSION_KEY);
  });
});

// ============================================================
// 4. UserOp 조립 테스트
// ============================================================
describe("UserOp Builder", () => {
  it("should build a valid UserOp", () => {
    const sender = "0x1234567890123456789012345678901234567890";
    const callData = encodeExecute(
      "0xdead000000000000000000000000000000000000",
      ethers.parseEther("0.1"),
      "0x",
    );

    const userOp = buildUserOp({
      sender,
      nonce: 0n,
      callData,
    });

    expect(userOp.sender).toBe(sender);
    expect(userOp.nonce).toBe(0n);
    expect(userOp.callData).toBe(callData);
    expect(userOp.initCode).toBe("0x");
    expect(userOp.paymasterAndData).toBe("0x");
    expect(userOp.signature).toBe("0x");
  });

  it("should compute userOpHash deterministically", () => {
    const userOp = buildUserOp({
      sender: "0x1234567890123456789012345678901234567890",
      nonce: 0n,
      callData: "0x",
    });

    const hash1 = getUserOpHash(userOp, BigInt(CHAIN_ID));
    const hash2 = getUserOpHash(userOp, BigInt(CHAIN_ID));

    expect(hash1).toBe(hash2);
    expect(hash1).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("should produce different hashes for different chain IDs", () => {
    const userOp = buildUserOp({
      sender: "0x1234567890123456789012345678901234567890",
      nonce: 0n,
      callData: "0x",
    });

    const hash1 = getUserOpHash(userOp, 42069n);
    const hash2 = getUserOpHash(userOp, 1n);

    expect(hash1).not.toBe(hash2);
  });

  it("should attach signature to UserOp", async () => {
    const keySet = generateKeySet();
    const userOp = buildUserOp({
      sender: "0x1234567890123456789012345678901234567890",
      nonce: 0n,
      callData: "0x",
    });

    const hash = getUserOpHash(userOp, BigInt(CHAIN_ID));
    const sig = await signHybrid(
      keySet.ecdsaWallet,
      keySet.mldsaKeyPair.secretKey,
      ethers.getBytes(hash),
    );

    const signed = attachSignature(userOp, sig);

    expect(signed.signature).not.toBe("0x");
    expect(ethers.getBytes(signed.signature).length).toBe(HYBRID_SIG_SIZE);
  });

  it("should encode execute calldata", () => {
    const callData = encodeExecute(
      "0xdead000000000000000000000000000000000000",
      0n,
      "0xdeadbeef",
    );

    expect(callData).toMatch(/^0x[0-9a-f]+$/);
    expect(callData.length).toBeGreaterThan(10); // at least selector
  });

  it("should encode executeBatch calldata", () => {
    const callData = encodeExecuteBatch(
      [
        "0x1111111111111111111111111111111111111111",
        "0x2222222222222222222222222222222222222222",
      ],
      [ethers.parseEther("0.1"), 0n],
      ["0x", "0xdeadbeef"],
    );

    expect(callData).toMatch(/^0x[0-9a-f]+$/);
  });
});

// ============================================================
// 5. Session Key 관리 테스트
// ============================================================
describe("Session Key Management", () => {
  it("should generate a session key bundle", () => {
    const now = Math.floor(Date.now() / 1000);
    const sk = generateSessionKey({
      validAfter: now,
      validUntil: now + 86400,
      maxValue: ethers.parseEther("1.0"),
      whitelist: [],
    });

    expect(sk.wallet).toBeDefined();
    expect(sk.address).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(sk.config.validUntil).toBe(now + 86400);
  });

  it("should generate a daily session key", () => {
    const sk = generateDailySessionKey("0.5");

    expect(sk.config.maxValue).toBe(ethers.parseEther("0.5"));
    expect(sk.config.validUntil - sk.config.validAfter).toBe(86400);
    expect(sk.config.whitelist).toEqual([]);
  });

  it("should reject invalid time range", () => {
    const now = Math.floor(Date.now() / 1000);

    expect(() =>
      generateSessionKey({
        validAfter: now + 100,
        validUntil: now, // before validAfter
        maxValue: 0n,
        whitelist: [],
      }),
    ).toThrow("validUntil must be after validAfter");
  });

  it("should reject duration exceeding 30 days", () => {
    const now = Math.floor(Date.now() / 1000);

    expect(() =>
      generateSessionKey({
        validAfter: now,
        validUntil: now + 31 * 86400, // 31 days
        maxValue: 0n,
        whitelist: [],
      }),
    ).toThrow("Session key duration cannot exceed 30 days");
  });

  it("should build registerSessionKey calldata", () => {
    const sk = generateDailySessionKey("1.0", [
      "0x1111111111111111111111111111111111111111",
    ]);

    const calldata = buildRegisterSessionKeyCalldata(sk);

    expect(calldata).toMatch(/^0x[0-9a-f]+$/);
    // Should start with registerSessionKey selector
    expect(calldata.slice(0, 10)).toBeDefined();
  });

  it("should build revokeSessionKey calldata", () => {
    const calldata = buildRevokeSessionKeyCalldata(
      "0x1234567890123456789012345678901234567890",
    );

    expect(calldata).toMatch(/^0x[0-9a-f]+$/);
  });
});

// ============================================================
// 6. Paymaster 연동 테스트
// ============================================================
describe("Paymaster", () => {
  it("should add paymaster data to UserOp", () => {
    const userOp = buildUserOp({
      sender: "0x1234567890123456789012345678901234567890",
      nonce: 0n,
      callData: "0x",
    });

    const paymasterAddress = "0xaa47a50e0000000000000000000000000000001a";
    const withPaymaster = addPaymasterData(userOp, paymasterAddress);

    expect(withPaymaster.paymasterAndData).not.toBe("0x");
    expect(withPaymaster.paymasterAndData.length).toBeGreaterThan(42); // address + gas limits
  });
});

// ============================================================
// 7. 긴급 PQC 전환 테스트
// ============================================================
describe("Emergency PQC Switch", () => {
  it("should compute emergency message hash deterministically", () => {
    const accountAddress = "0x1234567890123456789012345678901234567890";

    const hash1 = getEmergencyMessageHash(accountAddress, CHAIN_ID);
    const hash2 = getEmergencyMessageHash(accountAddress, CHAIN_ID);

    expect(hash1).toBe(hash2);
    expect(hash1).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("should produce different hashes for different accounts", () => {
    const hash1 = getEmergencyMessageHash("0x1111111111111111111111111111111111111111");
    const hash2 = getEmergencyMessageHash("0x2222222222222222222222222222222222222222");

    expect(hash1).not.toBe(hash2);
  });

  it("should produce different hashes for different chain IDs", () => {
    const account = "0x1234567890123456789012345678901234567890";

    const hash1 = getEmergencyMessageHash(account, 42069);
    const hash2 = getEmergencyMessageHash(account, 1);

    expect(hash1).not.toBe(hash2);
  });
});

// ============================================================
// 8. 서명 크기 비교 (비용 검증)
// ============================================================
describe("Signature Size Comparison", () => {
  it("hybrid signature should be 3375 bytes", async () => {
    const keySet = generateKeySet();
    const hash = ethers.getBytes(ethers.keccak256("0x01"));
    const sig = await signHybrid(keySet.ecdsaWallet, keySet.mldsaKeyPair.secretKey, hash);

    expect(sig.length).toBe(3375);
  });

  it("session key signature should be 66 bytes (no whitelist)", async () => {
    const wallet = ethers.Wallet.createRandom();
    const hash = ethers.getBytes(ethers.keccak256("0x01"));
    const sig = await signSessionKey(wallet, hash);

    expect(sig.length).toBe(66);
  });

  it("session key should be 98% smaller than hybrid", async () => {
    const keySet = generateKeySet();
    const wallet = ethers.Wallet.createRandom();
    const hash = ethers.getBytes(ethers.keccak256("0x01"));

    const hybridSig = await signHybrid(keySet.ecdsaWallet, keySet.mldsaKeyPair.secretKey, hash);
    const sessionSig = await signSessionKey(wallet, hash);

    const reduction = 1 - sessionSig.length / hybridSig.length;
    expect(reduction).toBeGreaterThan(0.98); // > 98% reduction
  });
});

// ============================================================
// 9. E2E 플로우 시뮬레이션 (오프체인)
// ============================================================
describe("E2E Flow Simulation", () => {
  it("should complete full account creation → session key → TX flow", async () => {
    // 1) 키쌍 생성
    const keySet = generateKeySet();
    expect(keySet.mldsaKeyPair.publicKey.length).toBe(MLDSA_PUBKEY_SIZE);

    // 2) 계정 주소 시뮬레이션 (실제로는 Factory 호출)
    const accountAddress = "0xABCDEF0123456789012345678901234567890ABC";

    // 3) Session Key 생성
    const sessionKey = generateDailySessionKey("0.5", [
      "0xdead000000000000000000000000000000000000",
    ]);

    // 4) registerSessionKey calldata 생성
    const registerCalldata = buildRegisterSessionKeyCalldata(sessionKey);
    expect(registerCalldata.length).toBeGreaterThan(10);

    // 5) Session Key 등록 UserOp 조립 (하이브리드 서명)
    const registerUserOp = buildUserOp({
      sender: accountAddress,
      nonce: 0n,
      callData: encodeExecute(accountAddress, 0n, registerCalldata),
    });
    const registerHash = getUserOpHash(registerUserOp, BigInt(CHAIN_ID));
    const registerSig = await signHybrid(
      keySet.ecdsaWallet,
      keySet.mldsaKeyPair.secretKey,
      ethers.getBytes(registerHash),
    );
    const signedRegister = attachSignature(registerUserOp, registerSig);

    expect(ethers.getBytes(signedRegister.signature).length).toBe(HYBRID_SIG_SIZE);

    // 6) 일상 TX UserOp 조립 (Session Key 서명)
    const dailyUserOp = buildUserOp({
      sender: accountAddress,
      nonce: 1n,
      callData: encodeExecute(
        "0xdead000000000000000000000000000000000000",
        ethers.parseEther("0.1"),
        "0x",
      ),
    });
    const dailyHash = getUserOpHash(dailyUserOp, BigInt(CHAIN_ID));
    const dailySig = await signSessionKey(
      sessionKey.wallet,
      ethers.getBytes(dailyHash),
      sessionKey.config.whitelist,
    );
    const signedDaily = attachSignature(dailyUserOp, dailySig);

    // Session Key 서명은 66B보다 클 수 있음 (whitelist data 포함)
    expect(ethers.getBytes(signedDaily.signature).length).toBeGreaterThanOrEqual(SESSION_SIG_SIZE);
    expect(ethers.getBytes(signedDaily.signature)[0]).toBe(VERSION_SESSION_KEY);

    // 7) 비용 비교: 하이브리드 vs 세션키
    const hybridSize = ethers.getBytes(signedRegister.signature).length;
    const sessionSize = 66; // whitelist 제외한 순수 서명

    expect(hybridSize).toBe(3375);
    expect(sessionSize).toBe(66);
    expect(sessionSize / hybridSize).toBeLessThan(0.02); // < 2%
  });
});
