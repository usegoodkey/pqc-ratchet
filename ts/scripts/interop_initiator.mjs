#!/usr/bin/env node
/**
 * interop_initiator.mjs — TypeScript (Alice) side of the Go<->TS interop test
 * with Go as the responder.
 *
 * Exchanges JSON lines with TestInteropGoTSInitiator over stdin and stdout:
 *   in   { bundle, contextHex, exporterLabel }   byte fields are hex
 *   out  { preKeyMessageHex, transcriptHashHex, exporterHex, frames }
 *   in   { frames }                              one line per turn
 *   out  { plaintexts, frames }                  what it read, and its next frames
 *
 * Requires: npm run build (builds build/)
 */

import { createInterface } from "node:readline";
import { createSessionInitiator, generateIdentity, marshalPreKeyMessageWire, NO_ONE_TIME_PRE_KEY } from "../build/index.js";

const fromHex = (s) => new Uint8Array(Buffer.from(s, "hex"));
const toHex = (b) => Buffer.from(b).toString("hex");
const send = (value) => process.stdout.write(`${JSON.stringify(value)}\n`);

let session;
let turn = 0;

// Overlapping calls on purpose: the session must order them itself.
async function sealTurn() {
  turn++;
  const texts = [1, 2, 3].map((n) => `TS turn ${turn} message ${n}`);
  return (await Promise.all(texts.map((t) => session.seal(new TextEncoder().encode(t))))).map(toHex);
}

async function start({ bundle, contextHex, exporterLabel }) {
  const alice = await generateIdentity(7, 0, 0);
  const result = await createSessionInitiator(
    alice,
    {
      registrationId: bundle.registrationId,
      identitySigningPub: fromHex(bundle.identitySigningPub),
      identityExchangePub: fromHex(bundle.identityExchangePub),
      exchangeKeySig: fromHex(bundle.exchangeKeySig),
      signedPreKeyPub: fromHex(bundle.signedPreKeyPub),
      signedPreKeyIndex: bundle.signedPreKeyIndex,
      signedPreKeySig: fromHex(bundle.signedPreKeySig),
      oneTimePreKeyPub: bundle.oneTimePreKeyPub ? fromHex(bundle.oneTimePreKeyPub) : null,
      oneTimePreKeyIndex: bundle.oneTimePreKeyPub ? bundle.oneTimePreKeyIndex : NO_ONE_TIME_PRE_KEY,
    },
    fromHex(contextHex),
  );
  session = result.session;
  const m = result.preKeyMessage;
  send({
    preKeyMessageHex: toHex(
      marshalPreKeyMessageWire({
        registrationID: m.registrationId,
        signedPreKeyIndex: m.signedPreKeyIndex,
        oneTimePreKeyIndex: m.oneTimePreKeyIndex,
        sessionContext: m.sessionContext,
        signingPub: m.identitySigningPub,
        exchangeKeySig: m.exchangeKeySig,
        exchangePub: m.identityExchangePub,
        baseKey: m.baseKey,
        ct1: m.ct1,
        ct2: m.ct2,
        ct4: m.ct4,
        initiatorSig: m.initiatorSig,
        signedMessageBytes: new Uint8Array(0),
      }),
    ),
    transcriptHashHex: toHex(session.transcriptHash),
    exporterHex: toHex(await session.exportKeyingMaterial(exporterLabel, new Uint8Array(0), 32)),
    frames: await sealTurn(),
  });
}

async function nextTurn({ frames }) {
  const opened = await Promise.all(frames.map((f) => session.open(fromHex(f))));
  send({ plaintexts: opened.map((p) => new TextDecoder().decode(p)), frames: await sealTurn() });
}

for await (const line of createInterface({ input: process.stdin })) {
  const message = JSON.parse(line);
  await (session ? nextTurn(message) : start(message));
}
