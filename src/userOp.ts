// QuantumShield SDK — UserOp 조립 & 번들러 전송

import { ethers } from "ethers";
import {
  ENTRY_POINT,
  ENTRY_POINT_ABI,
  SMART_ACCOUNT_ABI,
} from "./constants.js";

export interface PackedUserOperation {
  sender: string;
  nonce: bigint;
  initCode: string;
  callData: string;
  accountGasLimits: string; // bytes32: verificationGasLimit(16B) || callGasLimit(16B)
  preVerificationGas: bigint;
  gasFees: string;          // bytes32: maxPriorityFeePerGas(16B) || maxFeePerGas(16B)
  paymasterAndData: string;
  signature: string;
}

export interface UserOpParams {
  sender: string;
  nonce: bigint;
  callData: string;
  initCode?: string;
  paymasterAndData?: string;
  verificationGasLimit?: bigint;
  callGasLimit?: bigint;
  preVerificationGas?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
}

/**
 * UserOp 조립
 * ERC-4337 v0.7 PackedUserOperation 형식
 */
export function buildUserOp(params: UserOpParams): PackedUserOperation {
  const verificationGasLimit = params.verificationGasLimit ?? 200_000n;
  const callGasLimit = params.callGasLimit ?? 100_000n;
  const preVerificationGas = params.preVerificationGas ?? 50_000n;
  const maxFeePerGas = params.maxFeePerGas ?? 1_000_000_000n; // 1 gwei
  const maxPriorityFeePerGas = params.maxPriorityFeePerGas ?? 1_000_000_000n;

  // accountGasLimits = verificationGasLimit(16B) || callGasLimit(16B)
  const accountGasLimits = ethers.zeroPadValue(
    ethers.toBeHex(
      (verificationGasLimit << 128n) | callGasLimit,
    ),
    32,
  );

  // gasFees = maxPriorityFeePerGas(16B) || maxFeePerGas(16B)
  const gasFees = ethers.zeroPadValue(
    ethers.toBeHex(
      (maxPriorityFeePerGas << 128n) | maxFeePerGas,
    ),
    32,
  );

  return {
    sender: params.sender,
    nonce: params.nonce,
    initCode: params.initCode ?? "0x",
    callData: params.callData,
    accountGasLimits,
    preVerificationGas,
    gasFees,
    paymasterAndData: params.paymasterAndData ?? "0x",
    signature: "0x", // 서명은 나중에 추가
  };
}

/**
 * execute() calldata 생성 (단건 TX)
 */
export function encodeExecute(to: string, value: bigint, data: string): string {
  const iface = new ethers.Interface(SMART_ACCOUNT_ABI);
  return iface.encodeFunctionData("execute", [to, value, data]);
}

/**
 * executeBatch() calldata 생성 (배치 TX)
 */
export function encodeExecuteBatch(
  targets: string[],
  values: bigint[],
  datas: string[],
): string {
  const iface = new ethers.Interface(SMART_ACCOUNT_ABI);
  return iface.encodeFunctionData("executeBatch", [targets, values, datas]);
}

/**
 * UserOp 해시 계산 (오프체인)
 */
export function getUserOpHash(
  userOp: PackedUserOperation,
  chainId: bigint,
): string {
  const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
    [
      "address",    // sender
      "uint256",    // nonce
      "bytes32",    // keccak256(initCode)
      "bytes32",    // keccak256(callData)
      "bytes32",    // accountGasLimits
      "uint256",    // preVerificationGas
      "bytes32",    // gasFees
      "bytes32",    // keccak256(paymasterAndData)
    ],
    [
      userOp.sender,
      userOp.nonce,
      ethers.keccak256(userOp.initCode),
      ethers.keccak256(userOp.callData),
      userOp.accountGasLimits,
      userOp.preVerificationGas,
      userOp.gasFees,
      ethers.keccak256(userOp.paymasterAndData),
    ],
  );

  const userOpHashInner = ethers.keccak256(encoded);

  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["bytes32", "address", "uint256"],
      [userOpHashInner, ENTRY_POINT, chainId],
    ),
  );
}

/**
 * 번들러에 UserOp 제출 (JSON-RPC)
 *
 * @param bundlerUrl 번들러 RPC URL
 * @param userOp 서명된 UserOp
 * @returns userOpHash
 */
export async function sendUserOp(
  bundlerUrl: string,
  userOp: PackedUserOperation,
): Promise<string> {
  const body = {
    jsonrpc: "2.0",
    id: 1,
    method: "eth_sendUserOperation",
    params: [
      {
        sender: userOp.sender,
        nonce: ethers.toBeHex(userOp.nonce),
        initCode: userOp.initCode,
        callData: userOp.callData,
        accountGasLimits: userOp.accountGasLimits,
        preVerificationGas: ethers.toBeHex(userOp.preVerificationGas),
        gasFees: userOp.gasFees,
        paymasterAndData: userOp.paymasterAndData,
        signature: userOp.signature,
      },
      ENTRY_POINT,
    ],
  };

  const response = await fetch(bundlerUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  const result = (await response.json()) as { error?: { message: string }; result?: string };

  if (result.error) {
    throw new Error(`Bundler error: ${result.error.message}`);
  }

  return result.result as string;
}

/**
 * UserOp에 서명 첨부
 */
export function attachSignature(
  userOp: PackedUserOperation,
  signature: Uint8Array,
): PackedUserOperation {
  return {
    ...userOp,
    signature: ethers.hexlify(signature),
  };
}
