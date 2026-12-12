#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// gp CLI (Node). Portability rules (RFC-0001 Draft 0.2 section 9.3):
//   * every option accepts --flag=value, so values starting with '-' parse;
//   * stdin is read as raw bytes, stdout is written as raw UTF-8 with LF only;
//   * exit 0 = ok, 1 = rejected (error code on stdout), 2 = usage error.
import fs from 'node:fs';
import * as g from './gp_core.mjs';

const SPEC = { jcs: [], id: [], render: [], tag: ['key', 'path'], sign: ['seed'], verify: ['pub'] };

function usage(msg) {
  process.stderr.write('usage: gp {jcs|id|render|tag --key=K --path=P|sign --seed=S|verify --pub=K}\n' + 'gp: error: ' + msg + '\n');
  return 2;
}

function writeAll(buf) {
  // fs.writeSync on fd 1 avoids any newline or code-page translation
  let off = 0;
  while (off < buf.length) {
    try { off += fs.writeSync(1, buf, off, buf.length - off); } catch (e) { if (e.code !== 'EAGAIN') throw e; }
  }
}

export function main(argv) {
  const [cmd, ...rest] = argv;
  if (!cmd || !Object.prototype.hasOwnProperty.call(SPEC, cmd)) return usage('invalid command');
  const opts = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const m = /^--([a-z]+)(?:=([\s\S]*))?$/.exec(a);
    if (!m || !SPEC[cmd].includes(m[1])) return usage('unrecognized argument ' + a);
    if (m[2] !== undefined) opts[m[1]] = m[2];
    else if (i + 1 < rest.length && !rest[i + 1].startsWith('-')) opts[m[1]] = rest[++i];
    else return usage('argument --' + m[1] + ': expected one argument (use --' + m[1] + '=VALUE)');
  }
  for (const k of SPEC[cmd]) if (opts[k] === undefined) return usage('the following arguments are required: --' + k);
  const data = fs.readFileSync(0);
  try {
    const val = g.parseJson(data);
    let out;
    if (cmd === 'jcs') out = Buffer.concat([g.jcs(val), Buffer.from('\n')]);
    else if (cmd === 'id') out = Buffer.from(g.packetId(val) + '\n', 'ascii');
    else if (cmd === 'render') out = g.render(val);
    else if (cmd === 'tag') out = Buffer.from(g.matchTag(g.b64d(opts.key, 'E_KEY_ENCODING'), opts.path, val) + '\n', 'ascii');
    else if (cmd === 'sign') {
      const seed = g.b64d(opts.seed, 'E_KEY_ENCODING');
      if (seed.length !== 32) throw new g.GPError('E_KEY_ENCODING');
      out = Buffer.concat([g.jcs(g.signPacket(val, seed)), Buffer.from('\n')]);
    } else {
      const pub = g.b64d(opts.pub, 'E_KEY_ENCODING');
      if (pub.length !== 32) throw new g.GPError('E_KEY_ENCODING');
      g.checkSchema(val);
      if (val.issuer.key !== g.keyStr(pub)) throw new g.GPError('E_KEY_MISMATCH');
      g.verifyPacketCrypto(val);
      out = Buffer.from('ok ' + val.id + '\n', 'ascii');
    }
    writeAll(out);
    return 0;
  } catch (e) {
    if (!(e instanceof g.GPError)) throw e;
    writeAll(Buffer.from(e.code + '\n', 'ascii'));
    return 1;
  }
}

process.exitCode = main(process.argv.slice(2));
