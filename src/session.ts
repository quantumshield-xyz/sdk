// QuantumShield SDK — Session Key 관리
//
// v4.0 핵심: Session Key로 일상 TX를 처리하여 비용 96% 절감
//
// 플로우:
//   1. generateSessionKey() — 임시 ECDSA 키쌍 생성
//   2. buildRegisterSessionKeyCalldata() — registerSessionKey calldata 생성
//   3. → 하이브리드(0x01) 서명으로 등록 UserOp 전송
//   4. signSessionKey() — 이후 일상 TX는 Session Key로 서명 (66B)

import { ethers } from "ethers";
import { SMART_ACCOUNT_ABI } from "./constants.js";
import { signSessionKey } from "./signer.js";

export interface SessionKeyConfig {
  validAfter: number;        // UNIX timestamp (시작)
  validUntil: number;        // UNIX timestamp (만료)
  maxValue: bigint;          // TX당 최대 ETH (wei)
  whitelist: string[];       // 허용 대상 주소 목록 (빈 배열 = 무제한)
}

export interface SessionKeyBundle {
  wallet: ethers.Wallet | ethers.HDNodeWallet; // Session Key 지갑
  config: SessionKeyConfig;  // 등록 설정
  address: string;           // Session Key 주소
}

/**
 * Session Key 생성 (임시 ECDSA 키쌍)
 *
 * @param config Session Key 설정 (유효기간, 금액 제한, 화이트리스트)
 * @returns Session Key 번들 (지갑 + 설정)
 */
export function generateSessionKey(config: SessionKeyConfig): SessionKeyBundle {
  const wallet = ethers.Wallet.createRandom();

  // 유효성 검증
  if (config.validUntil <= config.validAfter) {
    throw new Error("validUntil must be after validAfter");
  }

  const maxDuration = 30 * 24 * 60 * 60; // 30일 (초)
  if (config.validUntil - config.validAfter > maxDuration) {
    throw new Error("Session key duration cannot exceed 30 days");
  }

  return {
    wallet,
    config,
    address: wallet.address,
  };
}

/**
 * 간편 Session Key 생성 (24시간, 금액 제한만)
 *
 * @param maxValueEth TX당 최대 ETH (예: "1.0")
 * @param whitelist 허용 대상 주소 (선택)
 * @returns Session Key 번들
 */
export function generateDailySessionKey(
  maxValueEth: string,
  whitelist: string[] = [],
): SessionKeyBundle {
  const now = Math.floor(Date.now() / 1000);
  return generateSessionKey({
    validAfter: now,
    validUntil: now + 24 * 60 * 60, // 24시간
    maxValue: ethers.parseEther(maxValueEth),
    whitelist,
  });
}

/**
 * registerSessionKey() calldata 생성
 * → execute(address(this), 0, calldata) UserOp으로 감싸서 하이브리드 서명
 */
export function buildRegisterSessionKeyCalldata(
  sessionKey: SessionKeyBundle,
): string {
  const iface = new ethers.Interface(SMART_ACCOUNT_ABI);

  return iface.encodeFunctionData("registerSessionKey", [
    sessionKey.address,
    sessionKey.config.validAfter,
    sessionKey.config.validUntil,
    sessionKey.config.maxValue,
    sessionKey.config.whitelist,
  ]);
}

/**
 * revokeSessionKey() calldata 생성
 */
export function buildRevokeSessionKeyCalldata(sessionKeyAddress: string): string {
  const iface = new ethers.Interface(SMART_ACCOUNT_ABI);
  return iface.encodeFunctionData("revokeSessionKey", [sessionKeyAddress]);
}

/**
 * Session Key로 TX 서명
 *
 * @param sessionKey Session Key 번들
 * @param userOpHash UserOp 해시
 * @returns 서명 (66B + 화이트리스트 데이터)
 */
export async function signWithSessionKey(
  sessionKey: SessionKeyBundle,
  userOpHash: Uint8Array,
): Promise<Uint8Array> {
  return signSessionKey(
    sessionKey.wallet,
    userOpHash,
    sessionKey.config.whitelist.length > 0 ? sessionKey.config.whitelist : undefined,
  );
}

/**
 * Session Key 정보 조회 (온체인)
 */
export async function getSessionKeyInfo(
  accountAddress: string,
  sessionKeyAddress: string,
  provider: ethers.Provider,
): Promise<{
  validAfter: number;
  validUntil: number;
  maxValue: bigint;
  whitelistRoot: string;
  isActive: boolean;
}> {
  const account = new ethers.Contract(accountAddress, SMART_ACCOUNT_ABI, provider);
  const sk = await account.sessionKeys(sessionKeyAddress);

  const now = Math.floor(Date.now() / 1000);
  const isActive = sk.validUntil > 0 && now >= sk.validAfter && now <= sk.validUntil;

  return {
    validAfter: Number(sk.validAfter),
    validUntil: Number(sk.validUntil),
    maxValue: sk.maxValue,
    whitelistRoot: sk.whitelistRoot,
    isActive,
  };
}
