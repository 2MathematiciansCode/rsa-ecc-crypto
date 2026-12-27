/* Encoding helpers for the Web Crypto API (base64, hex, PEM). */
(function () {
  "use strict";

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function bytesToBase64(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function base64ToBytes(value) {
    const cleaned = String(value).replace(/\s+/g, "");
    if (!cleaned) {
      throw new Error("Input is empty");
    }
    if (cleaned.length > 1_000_000) {
      throw new Error("Input is too large");
    }
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function arrayBufferToPem(buffer, label) {
    const b64 = bytesToBase64(new Uint8Array(buffer));
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
  }

  window.CryptoUtils = {
    enc,
    dec,
    bytesToBase64,
    base64ToBytes,
    bytesToHex,
    arrayBufferToPem,
  };
})();
