/* R1: what a file holds, to know it again when it's uploaded a second time (cyrb53 over the text, with its length: no
   crypto API needed, so it works over plain HTTP and in a worker) */
export function textDigest(t: string): string {
  var h1 = 0xdeadbeef,
    h2 = 0x41c6ce57;
  for (var i = 0; i < t.length; i++) {
    var c = t.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 2654435761);
    h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16) + (h1 >>> 0).toString(16) + ":" + t.length;
}
