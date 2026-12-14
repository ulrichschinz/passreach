// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Reproducible .tar.gz of release files (E-12, SEC-04): ustar entries in the
// given order under one top directory, mtime 0, uid/gid 0, no user names,
// mode 0755 for programs and 0644 otherwise; gzip without name and time.
// Usage: node tools/release/tar.mjs <out.tar.gz> <top-dir-name> <file>...

import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import process from "node:process";
import { gzipSync } from "node:zlib";

/**
 * @param {string} top the directory name inside the archive
 * @param {{ name: string, data: Uint8Array, exec: boolean }[]} files
 */
export function tarGz(top, files) {
  /** @type {Buffer[]} */
  const parts = [];
  const header = (/** @type {string} */ name, /** @type {number} */ size, /** @type {number} */ mode, /** @type {string} */ type) => {
    const h = Buffer.alloc(512);
    if (Buffer.byteLength(name) > 100) throw new Error(`tar: name too long: ${name}`);
    h.write(name, 0, "utf8");
    h.write(`${mode.toString(8).padStart(7, "0")}\0`, 100);
    h.write("0000000\0", 108); // uid
    h.write("0000000\0", 116); // gid
    h.write(`${size.toString(8).padStart(11, "0")}\0`, 124);
    h.write("00000000000\0", 136); // mtime 0
    h.write("        ", 148); // checksum placeholder
    h.write(type, 156);
    h.write("ustar\0", 257);
    h.write("00", 263);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
    return h;
  };
  parts.push(header(`${top}/`, 0, 0o755, "5"));
  for (const f of files) {
    parts.push(header(`${top}/${f.name}`, f.data.length, f.exec ? 0o755 : 0o644, "0"));
    parts.push(Buffer.from(f.data));
    const pad = (512 - (f.data.length % 512)) % 512;
    if (pad > 0) parts.push(Buffer.alloc(pad));
  }
  parts.push(Buffer.alloc(1024));
  // gzip header has no name and mtime 0; OS byte is fixed below for portability.
  const gz = gzipSync(Buffer.concat(parts), { level: 9 });
  gz[9] = 3; // OS = Unix, whatever machine wrote it
  return gz;
}

if (process.argv[1] !== undefined && basename(process.argv[1]) === "tar.mjs") {
  const [out, top, ...paths] = process.argv.slice(2);
  if (out === undefined || top === undefined || paths.length === 0) {
    process.stderr.write("usage: node tools/release/tar.mjs <out.tar.gz> <top-dir> <file>...\n");
    process.exit(2);
  }
  const files = paths.map((p) => {
    const exec = p.startsWith("+");
    const path = exec ? p.slice(1) : p;
    return { name: basename(path), data: readFileSync(path), exec };
  });
  writeFileSync(out, tarGz(top, files));
}
