/**
 * session-safety.spec.ts — key ownership, concurrent use, and rollback.
 */

import { expect, test } from "vitest";
import { generateIdentity, createSessionInitiator, createSessionResponder, unmarshalSignedMessage, type Identity, type Session } from "./index.js";

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

/** Handshake from a new initiator against bob's bundle, without a one-time pre-key. */
async function openSession(bob: Identity) {
  const alice = await generateIdentity(1, 0, 0);
  const { session: aliceSess, preKeyMessage } = await createSessionInitiator(alice, {
    registrationId: bob.id,
    identitySigningPub: bob.signingKey.publicKey,
    identityExchangePub: bob.exchangeKey.publicKey,
    signedPreKeyPub: bob.signedPreKeys[0].publicKey,
    signedPreKeyIndex: 0,
    signedPreKeySig: bob.signedPreKeySigs[0],
    oneTimePreKeyPub: null,
    oneTimePreKeyIndex: -1,
  });
  return { aliceSess, bobSess: await createSessionResponder(bob, preKeyMessage) };
}

async function roundTrip(from: Session, to: Session, text: string) {
  expect(dec(await to.open(await from.seal(enc(text))))).toBe(text);
}

// ─── Key ownership ───────────────────────────────────────────────────────────

test("several initiators can use one bundle", async () => {
  const bob = await generateIdentity(2, 1, 0);
  const signedPreKey = new Uint8Array(bob.signedPreKeys[0].privateKey);

  const first = await openSession(bob);
  const second = await openSession(bob);
  await roundTrip(first.aliceSess, first.bobSess, "first initiator");
  await roundTrip(first.bobSess, first.aliceSess, "reply to first");
  expect(bob.signedPreKeys[0].privateKey).toEqual(signedPreKey);

  await roundTrip(second.aliceSess, second.bobSess, "second initiator");
  await roundTrip(second.bobSess, second.aliceSess, "reply to second");

  // A handshake started after the others have ratcheted.
  const third = await openSession(bob);
  await roundTrip(third.aliceSess, third.bobSess, "third initiator");
  await roundTrip(third.bobSess, third.aliceSess, "reply to third");
}, 30_000);

// ─── Concurrent use ──────────────────────────────────────────────────────────

const texts = ["one", "two", "three", "four"];

/** Seal all texts at once and check that every frame has its own counter and opens. */
async function sealTogether(from: Session, to: Session, firstCounter: number) {
  const frames = await Promise.all(texts.map((t) => from.seal(enc(t))));
  expect(frames.map((f) => unmarshalSignedMessage(f).message.counter)).toEqual(texts.map((_, i) => firstCounter + i));
  const opened = await Promise.all(frames.map((f) => to.open(f)));
  expect(opened.map(dec)).toEqual(texts);
}

test("concurrent seals on an established session", async () => {
  const { aliceSess, bobSess } = await openSession(await generateIdentity(2, 1, 0));
  await roundTrip(aliceSess, bobSess, "warm-up");
  await sealTogether(aliceSess, bobSess, 1);
  await sealTogether(bobSess, aliceSess, 0);
  await roundTrip(aliceSess, bobSess, "after");
}, 30_000);

test("concurrent seals on a session's first message", async () => {
  const { aliceSess, bobSess } = await openSession(await generateIdentity(2, 1, 0));
  await sealTogether(aliceSess, bobSess, 0);
  await roundTrip(bobSess, aliceSess, "reply");
}, 30_000);

test("concurrent encryptMessage calls use distinct keys", async () => {
  const { aliceSess } = await openSession(await generateIdentity(2, 1, 0));
  const results = await Promise.all(texts.map((t) => aliceSess.encryptMessage(enc(t))));
  expect(results.map((r) => r.counter)).toEqual([0, 1, 2, 3]);
  expect(new Set(results.map((r) => r.hmacKey.join())).size).toBe(texts.length);
}, 30_000);

test("concurrent seal and out-of-order open", async () => {
  const { aliceSess, bobSess } = await openSession(await generateIdentity(2, 1, 0));
  await roundTrip(aliceSess, bobSess, "warm-up");
  await roundTrip(bobSess, aliceSess, "warm-up reply");
  const incoming = await Promise.all(texts.map((t) => aliceSess.seal(enc(t))));

  const replies: Promise<Uint8Array>[] = [];
  const opened = incoming.toReversed().map((frame) => {
    replies.push(bobSess.seal(enc("reply")));
    return bobSess.open(frame);
  });
  expect((await Promise.all(opened)).map(dec)).toEqual(texts.toReversed());

  // Replies span a ratchet step taken between two of the calls.
  for (const frame of await Promise.all(replies)) {
    expect(dec(await aliceSess.open(frame))).toBe("reply");
  }
}, 30_000);

test("a failed call does not block or fail the calls queued behind it", async () => {
  const { aliceSess, bobSess } = await openSession(await generateIdentity(2, 1, 0));
  await roundTrip(aliceSess, bobSess, "warm-up");
  const good = await aliceSess.seal(enc("good"));
  const bad = new Uint8Array(good);
  bad[bad.length - 1] ^= 1;

  const results = await Promise.allSettled([bobSess.open(bad), bobSess.open(good), bobSess.open(good), bobSess.seal(enc("reply"))]);
  expect(results.map((r) => r.status)).toEqual(["rejected", "fulfilled", "rejected", "fulfilled"]);
  expect(dec(await aliceSess.open((results[3] as PromiseFulfilledResult<Uint8Array>).value))).toBe("reply");
}, 30_000);
