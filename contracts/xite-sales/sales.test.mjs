import assert from "node:assert/strict";
import { test } from "node:test";
import { createAccount, createAddressFromString } from "@ethereumjs/util";
import { createVM } from "@ethereumjs/vm";
import { AbiCoder, Interface, ZeroAddress, ZeroHash, getBytes, hexlify, id, keccak256 } from "ethers";
import { build, compile } from "./build.mjs";

const sales = build();
const api = new Interface(sales.abi);
const account = n => createAddressFromString("0x" + n.repeat(40));
const [seller, alice, bob, payout] = ["1", "2", "3", "4"].map(account);
const price = 25n;
const subject = id("Example Xite item and fresh nonce");
const offerId = owner => keccak256(AbiCoder.defaultAbiCoder().encode(
  ["address", "bytes32"], [owner.toString(), subject]
));
const sale = offerId(seller);
const recipient = n => hexlify(new Uint8Array(1216).fill(n));
const first = recipient(1);
const second = recipient(2);

async function deploy(vm, artifact) {
  const { execResult, createdAddress } = await vm.evm.runCall({
    caller: seller, data: getBytes(artifact.bytecode)
  });
  assert.ifError(execResult.exceptionError);
  assert.equal(hexlify(execResult.returnValue), artifact.runtime);
  return createdAddress;
}

async function setup() {
  const vm = await createVM();
  for (const address of [seller, alice, bob]) {
    await vm.stateManager.putAccount(address, createAccount({ balance: 1000n }));
  }
  const to = await deploy(vm, sales);
  const balance = async address => (await vm.stateManager.getAccount(address))?.balance ?? 0n;

  async function call(caller, method, args, value = 0n, error) {
    const data = getBytes(api.encodeFunctionData(method, args));
    const { execResult: result } = await vm.evm.runCall({ caller, to, data, value });
    if (error) {
      assert.equal(result.exceptionError?.error, "revert");
      assert.equal(api.parseError(result.returnValue).name, error);
      assert.equal(result.logs.length, 0);
      return;
    }
    assert.ifError(result.exceptionError);
    return [...api.decodeFunctionResult(method, result.returnValue)];
  }

  async function open(single, target = payout, owner = seller) {
    const result = await call(owner, "create", [subject, target.toString(), price, single]);
    assert.deepEqual(result, [offerId(owner)]);
  }

  return {
    vm, to, balance, call, open,
    buy: (from, key, error, amount = price) => call(from, "buy", [sale, key], amount, error),
    offer: () => call(alice, "offer", [sale]),
    purchased: key => call(bob, "purchased", [sale, keccak256(key)]),
    order: (index, error) => call(bob, "order", [sale, index], 0n, error)
  };
}

test("build matches the runtime code and wire selectors pinned by EpixNet", () => {
  assert.equal(sales.codeHash, "0x7e8fdbb25aee09c18a84700fe23c68c5c3ebff1a2dc72c56937c4ea727cfed77");
  const methods = ["create", "buy", "offer", "order", "close", "purchased"];
  assert.deepEqual(methods.map(name => api.getFunction(name).selector),
    ["0xa0104e7f", "0x9b6ec0db", "0xdec4b4b8", "0xa67aa076", "0x39c79e0c", "0xff139338"]);
});

test("invalid terms, unknown offers and replacement attempts revert", async () => {
  const { to, call, open } = await setup();
  for (const args of [
    [ZeroHash, payout.toString(), price, true],
    [subject, ZeroAddress, price, true],
    [subject, to.toString(), price, true],
    [subject, payout.toString(), 0n, true]
  ]) await call(seller, "create", args, 0n, "InvalidTerms");
  await call(alice, "offer", [sale], 0n, "UnknownOffer");
  await call(alice, "buy", [sale, first], price, "UnknownOffer");
  await open(true);
  await call(seller, "create", [subject, seller.toString(), 1n, false], 0n, "OfferExists");
  await open(false, payout, bob);
  assert.notEqual(sale, offerId(bob));
});

test("invalid payments or malformed keys do not occupy the single slot", async () => {
  const { balance, open, buy, offer } = await setup();
  await open(true);
  for (const amount of [0n, price - 1n, price + 1n]) await buy(alice, first, "WrongPrice", amount);
  for (const key of ["0x", first.slice(0, -2), first + "00", first.slice(0, -64) + "0".repeat(64)]) {
    await buy(alice, key, "InvalidRecipient");
  }
  assert.equal(await balance(alice), 1000n);
  assert.equal(await balance(payout), 0n);
  assert.deepEqual(await offer(), [seller.toString(), subject, payout.toString(), price, true, false, 0n]);
});

test("single accepts the first mined payment and leaves the second buyer's value untouched", async () => {
  for (const [winner, loser] of [[alice, bob], [bob, alice]]) {
    const { to, balance, open, buy, offer, order, purchased, call } = await setup();
    await open(true);
    await buy(winner, first);
    await buy(loser, second, "SaleClosed");
    await call(seller, "create", [subject, payout.toString(), price, false], 0n, "OfferExists");
    assert.equal(await balance(winner), 1000n - price);
    assert.equal(await balance(loser), 1000n);
    assert.equal(await balance(payout), price);
    assert.equal(await balance(to), 0n);
    assert.deepEqual((await offer()).slice(-3), [true, true, 1n]);
    assert.deepEqual(await order(0), [first]);
    await order(1, "UnknownOrder");
    assert.deepEqual(await purchased(first), [true]);
    assert.deepEqual(await purchased(second), [false]);
  }
});

test("unlimited orders are distinct by recipient and survive seller closure", async () => {
  const { balance, open, buy, offer, order, call } = await setup();
  await open(false);
  await buy(alice, first);
  await buy(bob, first, "AlreadyPurchased");
  await buy(bob, second);
  assert.deepEqual((await offer()).slice(-3), [false, false, 2n]);
  await call(alice, "close", [sale], 0n, "NotSeller");
  await call(seller, "close", [sale]);
  await call(seller, "close", [sale], 0n, "SaleClosed");
  await buy(bob, recipient(3), "SaleClosed");
  assert.deepEqual((await offer()).slice(-2), [true, 2n]);
  assert.deepEqual(await order(0), [first]);
  assert.deepEqual(await order(1), [second]);
  assert.equal(await balance(payout), 2n * price);
  assert.equal(await balance(bob), 1000n - price);
});

test("a refusing payout contract rolls back payment, recipient and closure", async () => {
  const { vm, balance, open, buy, offer, purchased } = await setup();
  const target = await deploy(vm, compile("Refuse", `
    // SPDX-License-Identifier: MIT
    pragma solidity 0.8.39;
    contract Refuse { receive() external payable { revert(); } }
  `));
  await open(true, target);
  await buy(alice, first, "PaymentFailed");
  assert.deepEqual((await offer()).slice(-2), [false, 0n]);
  assert.deepEqual(await purchased(first), [false]);
  assert.equal(await balance(alice), 1000n);
  assert.equal(await balance(target), 0n);
});

test("payout callbacks cannot buy a second order while a payment is in progress", async () => {
  const { vm, balance, open, buy, offer } = await setup();
  const target = await deploy(vm, compile("Receiver", `
    // SPDX-License-Identifier: MIT
    pragma solidity 0.8.39;
    contract Receiver {
      receive() external payable {
        bytes memory key = new bytes(1216);
        key[1215] = 0x02;
        (bool ok, bytes memory data) = msg.sender.call{value: msg.value}(
          abi.encodeWithSignature("buy(bytes32,bytes)", bytes32(${sale}), key)
        );
        require(!ok && bytes4(data) == bytes4(keccak256("ReentrantCall()")));
      }
    }
  `));
  await open(false, target);
  await buy(alice, first);
  assert.deepEqual((await offer()).slice(-2), [false, 1n]);
  assert.equal(await balance(target), price);
});
