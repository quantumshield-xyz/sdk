// QuantumShield SDK — 긴급 PQC 전환
//
// ECDSA가 양자 공격으로 뚫렸을 때 ML-DSA 서명만으로 PQC-only 모드로 전환
// 2단계 프로세스: request → 24h 타임락 → execute

import { ethers } from "ethers";
import { signMLDSA } from "./keygen.js";
import { SMART_ACCOUNT_ABI, CHAIN_ID } from "./constants.js";

/**
 * 긴급 PQC 전환용 메시지 해시 생성
 *
 * @param accountAddress 스마트 계정 주소
 * @param chainId 체인 ID (기본: 42069)
 * @returns keccak256("emergencyPQCSwitch" || address || chainId)
 */
export function getEmergencyMessageHash(
  accountAddress: string,
  chainId: number = CHAIN_ID,
): string {
  return ethers.keccak256(
    ethers.solidityPacked(
      ["string", "address", "uint256"],
      ["emergencyPQCSwitch", accountAddress, chainId],
    ),
  );
}

/**
 * 긴급 PQC 전환 요청 (Step 1)
 * ML-DSA 서명만으로 호출 — ECDSA 불필요
 *
 * @param accountAddress 스마트 계정 주소
 * @param mldsaSecretKey ML-DSA 비밀키
 * @param signer 가스비 지불용 서명자 (아무나 가능)
 * @param chainId 체인 ID
 * @returns TX receipt
 */
export async function requestEmergencyPQCSwitch(
  accountAddress: string,
  mldsaSecretKey: Uint8Array,
  signer: ethers.Signer,
  chainId: number = CHAIN_ID,
): Promise<ethers.TransactionReceipt | null> {
  const msgHash = getEmergencyMessageHash(accountAddress, chainId);
  const msgHashBytes = ethers.getBytes(msgHash);

  // ML-DSA 서명 생성
  const mldsaSig = signMLDSA(mldsaSecretKey, msgHashBytes);

  // requestEmergencyPQCSwitch 직접 호출 (EntryPoint 우회)
  const account = new ethers.Contract(accountAddress, SMART_ACCOUNT_ABI, signer);
  const tx = await account.requestEmergencyPQCSwitch(msgHash, mldsaSig);
  return tx.wait();
}

/**
 * 긴급 PQC 전환 실행 (Step 2 — 24h 타임락 경과 후)
 *
 * @param accountAddress 스마트 계정 주소
 * @param mldsaSecretKey ML-DSA 비밀키
 * @param signer 가스비 지불용 서명자
 * @param chainId 체인 ID
 * @returns TX receipt
 */
export async function executeEmergencyPQCSwitch(
  accountAddress: string,
  mldsaSecretKey: Uint8Array,
  signer: ethers.Signer,
  chainId: number = CHAIN_ID,
): Promise<ethers.TransactionReceipt | null> {
  const msgHash = getEmergencyMessageHash(accountAddress, chainId);
  const msgHashBytes = ethers.getBytes(msgHash);

  // ML-DSA 서명 재생성 (타임락 경과 후)
  const mldsaSig = signMLDSA(mldsaSecretKey, msgHashBytes);

  const account = new ethers.Contract(accountAddress, SMART_ACCOUNT_ABI, signer);
  const tx = await account.executeEmergencyPQCSwitch(msgHash, mldsaSig);
  return tx.wait();
}

/**
 * 긴급 PQC 전환 상태 확인
 *
 * @returns { requested: boolean, requestedAt: number, timelockExpired: boolean }
 */
export async function getEmergencySwitchStatus(
  accountAddress: string,
  provider: ethers.Provider,
): Promise<{
  requested: boolean;
  requestedAt: number;
  timelockExpired: boolean;
  remainingSeconds: number;
}> {
  const account = new ethers.Contract(accountAddress, SMART_ACCOUNT_ABI, provider);
  const requestedAt = await account.pqcEmergencySwitchRequestedAt();
  const requestedAtNum = Number(requestedAt);

  const TIMELOCK = 24 * 60 * 60; // 24 hours
  const now = Math.floor(Date.now() / 1000);

  const requested = requestedAtNum > 0;
  const timelockExpired = requested && now >= requestedAtNum + TIMELOCK;
  const remainingSeconds = requested
    ? Math.max(0, requestedAtNum + TIMELOCK - now)
    : 0;

  return {
    requested,
    requestedAt: requestedAtNum,
    timelockExpired,
    remainingSeconds,
  };
}
