import { rov, rovErr, rovOk, txErr, txOk } from '@clarigen/test';
import { beforeEach, expect, test } from 'vitest';
import { accounts } from '../clarigen-types';
import { randomPoxAddress, stxToUStx } from '../test-helpers';
import {
  initPox5,
  payoutConfigCalldata,
  pox5,
  randomPayoutConfig,
  registerSignerManagerV2,
  signerManagerV2,
  signerManagerV2Errors,
  testSigner,
} from './pox-5-helpers';

const deployer = accounts.deployer.address;
const alice = accounts.wallet_1.address;
const bob = accounts.wallet_2.address;
const charlie = accounts.wallet_3.address;

beforeEach(() => {
  initPox5();
  registerSignerManagerV2();
});

function stake(signerCalldata: Uint8Array | null = null) {
  return pox5.stake({
    signerManager: signerManagerV2.identifier,
    amountUstx: stxToUStx(50_000),
    numCycles: 2n,
    startBurnHt: simnet.burnBlockHeight,
    signerCalldata,
  });
}

test('v2 is registered directly with pox-5', () => {
  expect(rov(pox5.getSignerInfo(signerManagerV2.identifier))).not.toBeNull();
});

test('staking with payout-config calldata stores the config', () => {
  const config = randomPayoutConfig({ l1Fee: 100n, minClaim: 5000n });
  txOk(stake(payoutConfigCalldata(config)), alice);
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toEqual(config);
});

function extend(signerCalldata: Uint8Array | null) {
  return pox5.stakeUpdate({
    signerManager: signerManagerV2.identifier,
    oldSignerManager: signerManagerV2.identifier,
    cyclesToExtend: 1n,
    amountIncrease: 0n,
    signerCalldata,
  });
}

test('staking without calldata leaves an existing config unchanged', () => {
  const config = randomPayoutConfig({ l1Fee: 100n, minClaim: 0n });
  txOk(stake(payoutConfigCalldata(config)), alice);
  txOk(extend(null), alice);
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toEqual(config);

  // A config set directly also survives staking without calldata.
  txOk(stake(), bob);
  const direct = { l1Withdrawal: null, sbtcRecipient: charlie };
  txOk(signerManagerV2.setPayoutConfig(direct), bob);
  txOk(extend(null), bob);
  expect(rov(signerManagerV2.getPayoutConfig(bob))).toEqual(direct);
});

test('calldata with no destinations clears the payout destination', () => {
  const config = randomPayoutConfig({ l1Fee: 100n, minClaim: 0n });
  txOk(stake(payoutConfigCalldata(config)), alice);
  const empty = { l1Withdrawal: null, sbtcRecipient: null };
  txOk(extend(payoutConfigCalldata(empty)), alice);
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toEqual(empty);
});

test('malformed calldata and pox-addrs are rejected', () => {
  expect(txErr(stake(new Uint8Array([1, 2, 3])), alice).value).toBe(
    signerManagerV2Errors.ERR_INVALID_CALLDATA,
  );
  const config = randomPayoutConfig({ l1Fee: 100n, minClaim: 0n });
  expect(
    rovOk(signerManagerV2.checkPoxAddr(config.l1Withdrawal!.poxAddr)),
  ).toBe(true);
  // P2TR (0x06) is valid with 32-byte hashbytes.
  expect(
    rovOk(
      signerManagerV2.checkPoxAddr({
        version: new Uint8Array([0x06]),
        hashbytes: new Uint8Array(32),
      }),
    ),
  ).toBe(true);
  // Versions above 0x04 require 32-byte hashbytes, so a 20-byte hash fails.
  config.l1Withdrawal!.poxAddr.version = new Uint8Array([0x06]);
  expect(
    rovErr(signerManagerV2.checkPoxAddr(config.l1Withdrawal!.poxAddr)),
  ).toBe(signerManagerV2Errors.ERR_INVALID_POX_ADDR);
  expect(txErr(stake(payoutConfigCalldata(config)), alice).value).toBe(
    signerManagerV2Errors.ERR_INVALID_POX_ADDR,
  );
  expect(
    txErr(
      signerManagerV2.setPayoutConfig({
        l1Withdrawal: config.l1Withdrawal,
        sbtcRecipient: null,
      }),
      alice,
    ).value,
  ).toBe(signerManagerV2Errors.ERR_INVALID_POX_ADDR);
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toBeNull();
});

test('a zero-length pox-addr version is rejected', () => {
  const config = randomPayoutConfig({ l1Fee: 100n, minClaim: 0n });
  config.l1Withdrawal!.poxAddr.version = new Uint8Array([]);
  expect(
    rovErr(signerManagerV2.checkPoxAddr(config.l1Withdrawal!.poxAddr)),
  ).toBe(signerManagerV2Errors.ERR_INVALID_POX_ADDR);
  expect(txErr(stake(payoutConfigCalldata(config)), alice).value).toBe(
    signerManagerV2Errors.ERR_INVALID_POX_ADDR,
  );
  expect(txErr(signerManagerV2.setPayoutConfig(config), alice).value).toBe(
    signerManagerV2Errors.ERR_INVALID_POX_ADDR,
  );
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toBeNull();
});

test('sbtc and fee recipients must be on this network and not the manager', () => {
  const mainnet = 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7';
  for (const recipient of [mainnet, signerManagerV2.identifier]) {
    const config = { l1Withdrawal: null, sbtcRecipient: recipient };
    expect(txErr(stake(payoutConfigCalldata(config)), alice).value).toBe(
      signerManagerV2Errors.ERR_INVALID_RECIPIENT,
    );
    expect(txErr(signerManagerV2.setPayoutConfig(config), alice).value).toBe(
      signerManagerV2Errors.ERR_INVALID_RECIPIENT,
    );
    expect(
      txErr(signerManagerV2.withdrawFees(0n, recipient), deployer).value,
    ).toBe(signerManagerV2Errors.ERR_INVALID_RECIPIENT);
    expect(
      txErr(signerManagerV2.sweepFeeRefunds(recipient), deployer).value,
    ).toBe(signerManagerV2Errors.ERR_INVALID_RECIPIENT);
  }
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toBeNull();
  txOk(
    signerManagerV2.setPayoutConfig({ l1Withdrawal: null, sbtcRecipient: bob }),
    alice,
  );
});

test('register-self rejects a signer manager other than itself', () => {
  expect(
    txErr(
      signerManagerV2.registerSelf({
        signerManager: testSigner.identifier,
        signerKey: new Uint8Array(33),
        authId: 2n,
        signerSig: new Uint8Array(65),
      }),
      deployer,
    ).value,
  ).toBe(signerManagerV2Errors.ERR_INVALID_SIGNER_MANAGER);
});

test('configs with both l1-withdrawal and sbtc-recipient are rejected', () => {
  const config = {
    ...randomPayoutConfig({ l1Fee: 100n, minClaim: 0n }),
    sbtcRecipient: bob,
  };
  expect(txErr(stake(payoutConfigCalldata(config)), alice).value).toBe(
    signerManagerV2Errors.ERR_INVALID_PAYOUT_CONFIG,
  );
  txOk(stake(), alice);
  expect(txErr(signerManagerV2.setPayoutConfig(config), alice).value).toBe(
    signerManagerV2Errors.ERR_INVALID_PAYOUT_CONFIG,
  );
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toBeNull();
});

test('validate-stake! errors when not called by the pox-5 contract', () => {
  const config = randomPayoutConfig({ l1Fee: 100n, minClaim: 0n });
  expect(
    txErr(
      signerManagerV2.validateStake_x({
        staker: alice,
        firstIndex: 0n,
        numIndexes: 1n,
        amountUstx: stxToUStx(50_000),
        amountSats: 0n,
        isBond: false,
        signerCalldata: payoutConfigCalldata(config),
      }),
      alice,
    ).value,
  ).toBe(signerManagerV2Errors.ERR_UNAUTHORIZED_CALLER);
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toBeNull();
});

test('stakers set and clear their payout config directly', () => {
  txOk(stake(), alice);
  const l1Withdrawal = {
    poxAddr: randomPoxAddress(),
    l1Fee: 200n,
    minClaim: 1000n,
  };
  txOk(
    signerManagerV2.setPayoutConfig({ l1Withdrawal, sbtcRecipient: null }),
    alice,
  );
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toEqual({
    l1Withdrawal,
    sbtcRecipient: null,
  });
  // Switch to sBTC paid to another address.
  txOk(
    signerManagerV2.setPayoutConfig({ l1Withdrawal: null, sbtcRecipient: bob }),
    alice,
  );
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toEqual({
    l1Withdrawal: null,
    sbtcRecipient: bob,
  });
  txOk(signerManagerV2.clearPayoutConfig(), alice);
  expect(rov(signerManagerV2.getPayoutConfig(alice))).toBeNull();
});

test('the allowlist is off by default and gates staking once enabled', () => {
  expect(rov(signerManagerV2.getUseAllowlist())).toBe(false);
  txOk(stake(), alice);

  expect(txErr(signerManagerV2.setUseAllowlist(true), alice).value).toBe(
    signerManagerV2Errors.ERR_UNAUTHORIZED_ADMIN,
  );
  expect(
    txErr(signerManagerV2.setAllowlisted({ staker: bob, allowed: true }), alice)
      .value,
  ).toBe(signerManagerV2Errors.ERR_UNAUTHORIZED_ADMIN);

  txOk(signerManagerV2.setUseAllowlist(true), deployer);
  expect(txErr(stake(), bob).value).toBe(
    signerManagerV2Errors.ERR_NOT_ALLOWLISTED,
  );
  // Existing positions are checked again on their next pox-5 call.
  expect(
    txErr(
      pox5.stakeUpdate({
        signerManager: signerManagerV2.identifier,
        oldSignerManager: signerManagerV2.identifier,
        cyclesToExtend: 1n,
        amountIncrease: 0n,
        signerCalldata: null,
      }),
      alice,
    ).value,
  ).toBe(signerManagerV2Errors.ERR_NOT_ALLOWLISTED);

  txOk(
    signerManagerV2.setAllowlisted({ staker: bob, allowed: true }),
    deployer,
  );
  expect(rov(signerManagerV2.isAllowlisted(bob))).toBe(true);
  txOk(stake(), bob);

  txOk(
    signerManagerV2.setAllowlisted({ staker: bob, allowed: false }),
    deployer,
  );
  expect(rov(signerManagerV2.isAllowlisted(bob))).toBe(false);
  txOk(signerManagerV2.setUseAllowlist(false), deployer);
  txOk(stake(), charlie);
});

test('admins set and clear the signer metadata uri', () => {
  const uri = 'https://example.com/signer.json';
  expect(rovOk(signerManagerV2.getTokenUri())).toBeNull();

  expect(txErr(signerManagerV2.setTokenUri(uri), alice).value).toBe(
    signerManagerV2Errors.ERR_UNAUTHORIZED_ADMIN,
  );

  txOk(signerManagerV2.setTokenUri(uri), deployer);
  expect(rovOk(signerManagerV2.getTokenUri())).toBe(uri);

  txOk(signerManagerV2.setTokenUri(null), deployer);
  expect(rovOk(signerManagerV2.getTokenUri())).toBeNull();
});

test('the last admin cannot remove themselves', () => {
  expect(rov(signerManagerV2.getAdminCount())).toBe(1n);
  expect(
    txErr(signerManagerV2.updateAdmin(deployer, false), deployer).value,
  ).toBe(signerManagerV2Errors.ERR_LAST_ADMIN);

  // Re-enabling an existing admin or disabling a non-admin is rejected.
  expect(
    txErr(signerManagerV2.updateAdmin(deployer, true), deployer).value,
  ).toBe(signerManagerV2Errors.ERR_ADMIN_UNCHANGED);
  expect(txErr(signerManagerV2.updateAdmin(bob, false), deployer).value).toBe(
    signerManagerV2Errors.ERR_ADMIN_UNCHANGED,
  );
  expect(rov(signerManagerV2.getAdminCount())).toBe(1n);

  txOk(signerManagerV2.updateAdmin(alice, true), deployer);
  expect(rov(signerManagerV2.getAdminCount())).toBe(2n);
  txOk(signerManagerV2.updateAdmin(deployer, false), deployer);
  expect(rov(signerManagerV2.isAdmin(deployer))).toBe(false);
  expect(rov(signerManagerV2.getAdminCount())).toBe(1n);

  expect(txErr(signerManagerV2.updateAdmin(alice, false), alice).value).toBe(
    signerManagerV2Errors.ERR_LAST_ADMIN,
  );
  expect(rov(signerManagerV2.isAdmin(alice))).toBe(true);
});
