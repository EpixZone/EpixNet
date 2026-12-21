// Legacy Xites use 20-byte Bech32. Native hybrid Xites use 32-byte Bech32m.
function isEpixXiteAddress(text) {
  if (typeof text !== "string" || ![43, 63].includes(text.length) || /[^A-Za-z0-9]/.test(text)) return false;
  const native = text.length === 63;
  const address = text.toLowerCase();
  if (!address.startsWith("epix1") || (text !== address && (native || text !== text.toUpperCase()))) return false;
  // The 52nd data word holds one payload bit followed by four zero bits.
  if (native && !"qs".includes(address.at(-7))) return false;

  const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  function addWord(word) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ word;
    for (let bit = 0; bit < generators.length; bit++) {
      if ((top >>> bit) & 1) checksum ^= generators[bit];
    }
  }

  // BIP-173 expands the HRP into its high bits, a zero, then its low bits.
  const hrp = "epix";
  for (const letter of hrp) addWord(letter.codePointAt(0) >>> 5);
  addWord(0);
  for (const letter of hrp) addWord(letter.codePointAt(0) & 31);
  for (const letter of address.slice(hrp.length + 1)) {
    const word = alphabet.indexOf(letter);
    if (word < 0) return false;
    addWord(word);
  }
  return checksum === (native ? 0x2bc830a3 : 1);
}
