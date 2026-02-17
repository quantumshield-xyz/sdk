// QuantumShield SDK — Paymaster 연동 (가스리스 TX)
//
// dApp 운영자가 사용자의 가스비를 대납하거나
// ERC-20 토큰으로 결제할 수 있도록 Paymaster를 연동합니다.

import { ethers } from "ethers";
import { PAYMASTER_ABI, ENTRY_POINT_ABI, ENTRY_POINT } from "./constants.js";
import type { PackedUserOperation } from "./userOp.js";

/**
 * UserOp에 Paymaster 데이터 추가
 * Paymaster가 가스를 대납하도록 paymasterAndData 필드를 설정합니다.
 *
 * @param userOp 기본 UserOp (paymasterAndData 미설정)
 * @param paymasterAddress Paymaster 컨트랙트 주소
 * @param paymasterVerificationGasLimit Paymaster 검증 가스 한도
 * @param paymasterPostOpGasLimit postOp 가스 한도
 * @returns paymasterAndData가 설정된 UserOp
 */
export function addPaymasterData(
  userOp: PackedUserOperation,
  paymasterAddress: string,
  paymasterVerificationGasLimit: bigint = 100_000n,
  paymasterPostOpGasLimit: bigint = 50_000n,
): PackedUserOperation {
  // ERC-4337 v0.7 paymasterAndData 형식:
  // paymaster(20B) + paymasterVerificationGasLimit(16B) + paymasterPostOpGasLimit(16B) + paymasterData
  const paymasterAndData = ethers.solidityPacked(
    ["address", "uint128", "uint128"],
    [paymasterAddress, paymasterVerificationGasLimit, paymasterPostOpGasLimit],
  );

  return {
    ...userOp,
    paymasterAndData: ethers.hexlify(paymasterAndData),
  };
}

/**
 * Paymaster에 계정 스폰서 등록
 * Paymaster 운영자(owner)만 호출 가능
 */
export async function addSponsoredAccount(
  paymasterAddress: string,
  accountAddress: string,
  ownerSigner: ethers.Signer,
): Promise<ethers.TransactionReceipt | null> {
  const paymaster = new ethers.Contract(paymasterAddress, PAYMASTER_ABI, ownerSigner);
  const tx = await paymaster.addSponsoredAccount(accountAddress);
  return tx.wait();
}

/**
 * Paymaster에 ETH 입금 (EntryPoint deposit)
 */
export async function depositToPaymaster(
  paymasterAddress: string,
  amount: bigint,
  signer: ethers.Signer,
): Promise<ethers.TransactionReceipt | null> {
  const paymaster = new ethers.Contract(paymasterAddress, PAYMASTER_ABI, signer);
  const tx = await paymaster.deposit({ value: amount });
  return tx.wait();
}

/**
 * Paymaster의 EntryPoint 잔고 조회
 */
export async function getPaymasterBalance(
  paymasterAddress: string,
  provider: ethers.Provider,
): Promise<bigint> {
  const entryPoint = new ethers.Contract(ENTRY_POINT, ENTRY_POINT_ABI, provider);
  return entryPoint.balanceOf(paymasterAddress);
}

/**
 * 계정이 스폰서 대상인지 확인
 */
export async function isSponsored(
  paymasterAddress: string,
  accountAddress: string,
  provider: ethers.Provider,
): Promise<boolean> {
  const paymaster = new ethers.Contract(paymasterAddress, PAYMASTER_ABI, provider);
  return paymaster.sponsoredAccounts(accountAddress);
}
