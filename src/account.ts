// QuantumShield SDK — 스마트 계정 생성 & 관리

import { ethers } from "ethers";
import {
  FACTORY_ABI,
  SMART_ACCOUNT_ABI,
  ENTRY_POINT_ABI,
  ENTRY_POINT,
} from "./constants.js";

export interface AccountInfo {
  accountAddress: string;
  owner: string;
  keyBlob: string;
  keyBlobHash: string;
  pqcOnlyEnabled: boolean;
  ecdsaOnlyEnabled: boolean;
}

/**
 * Factory를 통해 새 QuantumShield 스마트 계정 생성
 *
 * @param factoryAddress 배포된 Factory 주소
 * @param verifierAddress 배포된 Verifier 주소
 * @param ownerAddress ECDSA 소유자 주소
 * @param mldsaPubKey ML-DSA-65 공개키 (1952B)
 * @param salt CREATE2 salt
 * @param signer 트랜잭션 서명자 (가스 지불)
 * @returns 생성된 계정 주소
 */
export async function createAccount(
  factoryAddress: string,
  verifierAddress: string,
  ownerAddress: string,
  mldsaPubKey: Uint8Array,
  salt: bigint,
  signer: ethers.Signer,
): Promise<string> {
  const factory = new ethers.Contract(factoryAddress, FACTORY_ABI, signer);

  const tx = await factory.createAccount(
    ownerAddress,
    mldsaPubKey,
    verifierAddress,
    salt,
  );
  const receipt = await tx.wait();

  // AccountCreated 이벤트에서 계정 주소 추출
  const iface = new ethers.Interface(FACTORY_ABI);
  for (const log of receipt.logs) {
    try {
      const parsed = iface.parseLog({ topics: log.topics as string[], data: log.data });
      if (parsed && parsed.name === "AccountCreated") {
        return parsed.args[0] as string; // account address
      }
    } catch {
      // 다른 컨트랙트의 로그 → 무시
    }
  }

  // 이벤트 파싱 실패 시 getAddress로 계산
  return factory.getFunction("getAddress")(ownerAddress, salt);
}

/**
 * 계정 주소 사전 계산 (배포 전)
 */
export async function getAccountAddress(
  factoryAddress: string,
  ownerAddress: string,
  salt: bigint,
  provider: ethers.Provider,
): Promise<string> {
  const factory = new ethers.Contract(factoryAddress, FACTORY_ABI, provider);
  return factory.getFunction("getAddress")(ownerAddress, salt);
}

/**
 * 계정 정보 조회
 */
export async function getAccountInfo(
  accountAddress: string,
  provider: ethers.Provider,
): Promise<AccountInfo> {
  const account = new ethers.Contract(accountAddress, SMART_ACCOUNT_ABI, provider);

  const [owner, keyBlob, keyBlobHash, pqcOnly, ecdsaOnly] = await Promise.all([
    account.owner(),
    account.keyBlob(),
    account.keyBlobHash(),
    account.pqcOnlyEnabled(),
    account.ecdsaOnlyEnabled(),
  ]);

  return {
    accountAddress,
    owner,
    keyBlob,
    keyBlobHash,
    pqcOnlyEnabled: pqcOnly,
    ecdsaOnlyEnabled: ecdsaOnly,
  };
}

/**
 * 계정의 현재 nonce 조회 (EntryPoint에서)
 */
export async function getAccountNonce(
  accountAddress: string,
  provider: ethers.Provider,
): Promise<bigint> {
  const entryPoint = new ethers.Contract(ENTRY_POINT, ENTRY_POINT_ABI, provider);
  return entryPoint.getNonce(accountAddress, 0);
}

/**
 * SmartAccount 컨트랙트 인스턴스 생성
 */
export function getAccountContract(
  accountAddress: string,
  signerOrProvider: ethers.Signer | ethers.Provider,
): ethers.Contract {
  return new ethers.Contract(accountAddress, SMART_ACCOUNT_ABI, signerOrProvider);
}
