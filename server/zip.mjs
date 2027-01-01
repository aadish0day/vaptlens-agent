/* A ZIP written as it goes (deflate, sizes in a data descriptor after each file), for exports too large to build in
   memory: the evidence pack of a workspace shown from the server. write(buffer) returns a promise (backpressure).
   ponytail: no ZIP64, so the archive and each file stay under 4 GB; add ZIP64 records if a pack ever gets there */
import { createDeflateRaw, crc32 } from "node:zlib";

const dosTime = (d) => ({
  time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
  date: ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
});

export function zipWriter(write) {
  const central = [];
  let offset = 0;
  const put = async (b) => {
    offset += b.length;
    if (offset > 0xffffffff) throw new Error("The export is past 4 GB, more than a ZIP without ZIP64 holds.");
    await write(b);
  };
  return {
    /* chunks: strings or Buffers, or an async iterable of them */
    async file(name, chunks) {
      const nameB = Buffer.from(name, "utf8"),
        t = dosTime(new Date()),
        start = offset;
      const lh = Buffer.alloc(30);
      lh.writeUInt32LE(0x04034b50, 0);
      lh.writeUInt16LE(20, 4);
      lh.writeUInt16LE(0x0808, 6); /* sizes in the data descriptor; UTF-8 name */
      lh.writeUInt16LE(8, 8);
      lh.writeUInt16LE(t.time, 10);
      lh.writeUInt16LE(t.date, 12);
      lh.writeUInt16LE(nameB.length, 26);
      await put(Buffer.concat([lh, nameB]));
      let crc = 0,
        size = 0,
        csize = 0;
      const def = createDeflateRaw(),
        pending = [];
      def.on("data", (d) => pending.push(d));
      const drain = async () => {
        while (pending.length) {
          const d = pending.shift();
          csize += d.length;
          await put(d);
        }
      };
      for await (const c of typeof chunks === "string" || Buffer.isBuffer(chunks) ? [chunks] : chunks) {
        const b = Buffer.isBuffer(c) ? c : Buffer.from(String(c), "utf8");
        if (!b.length) continue;
        crc = crc32(b, crc);
        size += b.length;
        await new Promise((ok, no) => def.write(b, (e) => (e ? no(e) : ok())));
        await drain();
      }
      const ended = new Promise((ok, no) => {
        def.once("end", ok);
        def.once("error", no);
      });
      def.end();
      await ended;
      await drain();
      const dd = Buffer.alloc(16);
      dd.writeUInt32LE(0x08074b50, 0);
      dd.writeUInt32LE(crc >>> 0, 4);
      dd.writeUInt32LE(csize, 8);
      dd.writeUInt32LE(size, 12);
      await put(dd);
      const ch = Buffer.alloc(46);
      ch.writeUInt32LE(0x02014b50, 0);
      ch.writeUInt16LE(20, 4);
      ch.writeUInt16LE(20, 6);
      ch.writeUInt16LE(0x0808, 8);
      ch.writeUInt16LE(8, 10);
      ch.writeUInt16LE(t.time, 12);
      ch.writeUInt16LE(t.date, 14);
      ch.writeUInt32LE(crc >>> 0, 16);
      ch.writeUInt32LE(csize, 20);
      ch.writeUInt32LE(size, 24);
      ch.writeUInt16LE(nameB.length, 28);
      ch.writeUInt32LE(start, 42);
      central.push(Buffer.concat([ch, nameB]));
    },
    async end() {
      const at = offset;
      for (const c of central) await put(c);
      const e = Buffer.alloc(22);
      e.writeUInt32LE(0x06054b50, 0);
      e.writeUInt16LE(central.length, 8);
      e.writeUInt16LE(central.length, 10);
      e.writeUInt32LE(offset - at, 12);
      e.writeUInt32LE(at, 16);
      await put(e);
    },
  };
}
