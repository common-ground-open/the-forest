#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// gp v1.2 CLI (Node 18+ built-ins). Portability rules (RFC-0001 section 9.3):
//   * every option accepts --flag=value, so base64url values starting with '-' parse;
//   * stdin is read as raw bytes, stdout is written as raw bytes with LF only;
//   * exit 0 = ok, 1 = rejected (reason code alone on stdout), 2 = usage error.
// Commands and behavior mirror python/gp_v12_cli.py exactly (see its docstring).
import fs from 'node:fs';
import * as g from './gp_v12.mjs';

const SPEC = {
  jcs: [], id: [], render: [], tag: ['key', 'path'], sign: ['seed'], verify: ['pub'],
  'aead-seal': ['key', 'nonce', 'aad'], 'aead-open': ['key', 'nonce', 'aad'],
  'vault-seal': ['key', 'nonce', 'grove', 'epoch', 'packet', 'pointer'], 'vault-open': ['key'],
  'merkle-root': [], 'merkle-prove': ['index'], 'merkle-verify': ['index', 'size', 'root'],
  'merkle-consistency': ['first'], 'merkle-verify-consistency': ['first', 'second', 'root1', 'root2'], pred: [],
};
const OPT = /^--([a-z0-9]+)(?:=([\s\S]*))?$/;

function writeAll(fd, buf) {
  // fs.writeSync on a raw fd avoids any newline or code-page translation
  let off = 0;
  while (off < buf.length) {
    try { off += fs.writeSync(fd, buf, off, buf.length - off); } catch (e) { if (e.code !== 'EAGAIN') throw e; }
  }
}
const out = (b) => writeAll(1, b);
function usage(msg) {
  writeAll(2, Buffer.from('usage: gp_v12 COMMAND [--flag=value ...]\ngp: error: ' + msg + '\n', 'utf8'));
  return 2;
}
function toInt(s) {
  if (!/^(0|[1-9][0-9]{0,14})$/.test(s)) throw new g.GPError('E_SCHEMA', 'integer option');
  return Number(s);
}
function leaves(val) {
  if (!Array.isArray(val)) throw new g.GPError('E_MERKLE_ENCODING');
  return val.map((h) => {
    if (typeof h !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(h)) throw new g.GPError('E_MERKLE_ENCODING');
    return Buffer.from(h, 'hex');
  });
}
const stripLf = (d) => (d.length && d[d.length - 1] === 0x0a ? d.subarray(0, d.length - 1) : d);
const isAscii = (d) => !d.some((x) => x > 0x7f);
const sortedKeys = (o) => Object.keys(o).sort().join(',');

export function main(argv) {
  const [cmd, ...rest] = argv;
  if (!cmd || !Object.prototype.hasOwnProperty.call(SPEC, cmd)) return usage('invalid command');
  const opts = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const m = OPT.exec(a);
    if (!m || !SPEC[cmd].includes(m[1])) return usage('unrecognized argument ' + a);
    if (m[2] !== undefined) opts[m[1]] = m[2];
    else if (i + 1 < rest.length && !rest[i + 1].startsWith('-')) opts[m[1]] = rest[++i];
    else return usage('argument --' + m[1] + ': expected one argument (use --' + m[1] + '=VALUE)');
  }
  for (const k of SPEC[cmd]) if (opts[k] === undefined) return usage('the following arguments are required: --' + k);
  const data = fs.readFileSync(0);
  try {
    if (cmd === 'aead-seal') {
      out(Buffer.from(g.b64e(g.aeadSeal(g.b64d(opts.key, 'E_VAULT_KEY'), g.b64d(opts.nonce, 'E_VAULT_NONCE'), g.b64d(opts.aad), data)) + '\n', 'ascii'));
      return 0;
    }
    if (cmd === 'aead-open') {
      const txt = stripLf(data);
      if (!isAscii(txt)) throw new g.GPError('E_B64');
      out(g.aeadOpen(g.b64d(opts.key, 'E_VAULT_KEY'), g.b64d(opts.nonce, 'E_VAULT_NONCE'), g.b64d(opts.aad), g.b64d(txt.toString('ascii'))));
      return 0;
    }
    if (cmd === 'vault-seal') {
      const txt = stripLf(data);
      if (!isAscii(txt)) throw new g.GPError('E_DISCLOSURE');
      const disc = txt.toString('ascii');
      g.openDisclosure(disc);
      for (const k of ['grove', 'epoch', 'packet', 'pointer']) g.validateValue(opts[k]);
      const rec = g.vaultSealRecord(g.b64d(opts.key, 'E_VAULT_KEY'), g.b64d(opts.nonce, 'E_VAULT_NONCE'), opts.grove, opts.epoch, opts.packet, opts.pointer, disc);
      out(Buffer.concat([g.jcs(rec), Buffer.from('\n')]));
      return 0;
    }
    const val = g.parseJson(data);
    let o;
    if (cmd === 'jcs') o = Buffer.concat([g.jcs(val), Buffer.from('\n')]);
    else if (cmd === 'id') o = Buffer.from(g.packetId(val) + '\n', 'ascii');
    else if (cmd === 'render') o = g.render(val);
    else if (cmd === 'tag') o = Buffer.from(g.matchTag(g.b64d(opts.key, 'E_KEY_ENCODING'), opts.path, val) + '\n', 'ascii');
    else if (cmd === 'sign') {
      const seed = g.b64d(opts.seed, 'E_KEY_ENCODING');
      if (seed.length !== 32) throw new g.GPError('E_KEY_ENCODING');
      o = Buffer.concat([g.jcs(g.signPacket(val, seed)), Buffer.from('\n')]);
    } else if (cmd === 'verify') {
      const pub = g.b64d(opts.pub, 'E_KEY_ENCODING');
      if (pub.length !== 32) throw new g.GPError('E_KEY_ENCODING');
      g.checkSchema(val);
      if (val.issuer.key !== g.keyStr(pub)) throw new g.GPError('E_KEY_MISMATCH');
      g.verifyPacketCrypto(val);
      o = Buffer.from('ok ' + val.id + '\n', 'ascii');
    } else if (cmd === 'vault-open') o = Buffer.from(g.vaultOpenRecord(val, opts.key) + '\n', 'ascii');
    else if (cmd === 'merkle-root') o = Buffer.from(g.mth(leaves(val)).toString('hex') + '\n', 'ascii');
    else if (cmd === 'merkle-prove') o = Buffer.concat([g.jcs(g.inclusionPath(toInt(opts.index), leaves(val)).map((h) => h.toString('hex'))), Buffer.from('\n')]);
    else if (cmd === 'merkle-verify') {
      if (!(val !== null && typeof val === 'object' && !Array.isArray(val)) || sortedKeys(val) !== 'leaf,proof') throw new g.GPError('E_SCHEMA');
      g.verifyInclusion(val.leaf, toInt(opts.index), toInt(opts.size), val.proof, opts.root);
      o = Buffer.from('ok\n', 'ascii');
    } else if (cmd === 'merkle-consistency') o = Buffer.concat([g.jcs(g.consistencyPath(toInt(opts.first), leaves(val)).map((h) => h.toString('hex'))), Buffer.from('\n')]);
    else if (cmd === 'merkle-verify-consistency') {
      g.verifyConsistency(toInt(opts.first), toInt(opts.second), opts.root1, opts.root2, val);
      o = Buffer.from('ok\n', 'ascii');
    } else if (cmd === 'pred') {
      if (!(val !== null && typeof val === 'object' && !Array.isArray(val)) || sortedKeys(val) !== 'predicate,tables') throw new g.GPError('E_SCHEMA');
      o = Buffer.concat([g.jcs(g.evalPredicate(val.predicate, val.tables)), Buffer.from('\n')]);
    }
    out(o);
    return 0;
  } catch (e) {
    if (!(e instanceof g.GPError)) throw e;
    out(Buffer.from(e.code + '\n', 'ascii'));
    return 1;
  }
}

process.exitCode = main(process.argv.slice(2));
