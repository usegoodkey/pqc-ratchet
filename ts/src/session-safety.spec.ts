/**
 * session-safety.spec.ts — key ownership, concurrent use, and rollback.
 */

import { expect, test } from "vitest";
import { generateIdentity, createSessionInitiator, createSessionResponder, type Identity, type Session } from "./index.js";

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
