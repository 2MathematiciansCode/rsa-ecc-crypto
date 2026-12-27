/* CryptoLab — interactive RSA & ECC playground powered by the Web Crypto API. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const subtle = window.crypto && window.crypto.subtle;
  const hasSubtle = Boolean(subtle);
  const { enc, dec, bytesToBase64, base64ToBytes, bytesToHex, arrayBufferToPem } = window.CryptoUtils;

  const state = {
    rsaEncrypt: { keys: null, bits: 2048 },
    rsaSign: { keys: null, bits: 2048 },
    ecdsa: { keys: null, curve: "P-256" },
    ecdh: { curve: "P-256", alice: null, bob: null },
  };

  // ------------------------------------------------------------------
  // Generic UI helpers
  // ------------------------------------------------------------------

  function showError(id, message) {
    const el = $(id);
    if (!el) return;
    el.textContent = message;
    el.hidden = false;
  }

  function clearError(id) {
    const el = $(id);
    if (!el) return;
    el.hidden = true;
    el.textContent = "";
  }

  function setPill(id, text, kind) {
    const el = $(id);
    el.textContent = text;
    el.className = kind ? `pill ${kind}` : "pill";
  }

  function setResult(id, valid, message) {
    const el = $(id);
    el.textContent = message;
    el.className = `result show ${valid ? "valid" : "invalid"}`;
  }

  function hideResult(id) {
    const el = $(id);
    el.className = "result";
    el.textContent = "";
  }

  async function withBusy(button, action) {
    button.classList.add("is-busy");
    try {
      await action();
    } finally {
      button.classList.remove("is-busy");
    }
  }

  function describeError(error) {
    if (!error) return "Unknown error.";
    const name = error.name || "";
    if (name === "InvalidCharacterError" || name === "DataError") {
      return "Invalid base64 input — check the pasted value.";
    }
    if (name === "NotSupportedError") {
      return "This browser does not support the selected algorithm or key size.";
    }
    if (name === "OperationError") {
      return "The operation failed — the key, ciphertext or signature does not match.";
    }
    return error.message || String(error);
  }

  // ------------------------------------------------------------------
  // Tabs
  // ------------------------------------------------------------------

  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  function activateTab(tab, focus) {
    tabs.forEach((t) => {
      const selected = t === tab;
      t.setAttribute("aria-selected", String(selected));
      t.tabIndex = selected ? 0 : -1;
    });
    panels.forEach((panel) => {
      panel.hidden = panel.id !== tab.getAttribute("aria-controls");
    });
    if (focus) tab.focus();
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
      else if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
      else if (event.key === "Home") next = tabs[0];
      else if (event.key === "End") next = tabs[tabs.length - 1];
      if (next) {
        event.preventDefault();
        activateTab(next, true);
      }
    });
  });

  document.querySelectorAll("[data-open-tab]").forEach((button) => {
    button.addEventListener("click", () => {
      const tab = $(button.getAttribute("data-open-tab"));
      if (tab) {
        activateTab(tab);
        tab.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });

  // ------------------------------------------------------------------
  // Copy buttons
  // ------------------------------------------------------------------

  document.querySelectorAll("[data-copy]").forEach((button) => {
    const original = button.textContent;
    let timer = null;
    button.addEventListener("click", async () => {
      const target = $(button.getAttribute("data-copy"));
      if (!target) return;
      const text = typeof target.value === "string" ? target.value : target.textContent;
      if (!text) {
        button.textContent = "Empty";
      } else {
        try {
          await navigator.clipboard.writeText(text);
          button.textContent = "Copied ✓";
        } catch (error) {
          target.focus();
          if (typeof target.select === "function") target.select();
          button.textContent = "Press Ctrl+C";
        }
      }
      clearTimeout(timer);
      timer = setTimeout(() => {
        button.textContent = original;
      }, 1400);
    });
  });

  // ==================================================================
  // 1. RSA-OAEP encrypt / decrypt
  // ==================================================================

  const rsaEnc = {
    maxPlaintextBytes(bits) {
      return bits / 8 - 2 * 32 - 2;
    },
    updateCounter() {
      const bits = Number($("rsa-enc-bits").value);
      const max = this.maxPlaintextBytes(bits);
      const used = enc.encode($("rsa-enc-plaintext").value).length;
      const counter = $("rsa-enc-count");
      counter.textContent = `${used} / ${max} bytes`;
      counter.classList.toggle("over", used > max);
    },
    resetKeys() {
      state.rsaEncrypt.keys = null;
      state.rsaEncrypt.bits = Number($("rsa-enc-bits").value);
      $("rsa-enc-public").value = "";
      $("rsa-enc-private").value = "";
      $("rsa-enc-ciphertext").value = "";
      $("rsa-enc-decrypt-input").value = "";
      $("rsa-enc-decrypted").value = "";
      $("rsa-enc-key-details").hidden = true;
      $("rsa-enc-encrypt").disabled = true;
      $("rsa-enc-decrypt").disabled = true;
      setPill("rsa-enc-status", "No key pair yet", "");
      clearError("rsa-enc-error");
      this.updateCounter();
    },
  };

  $("rsa-enc-bits").addEventListener("change", () => rsaEnc.resetKeys());
  $("rsa-enc-plaintext").addEventListener("input", () => rsaEnc.updateCounter());

  $("rsa-enc-generate").addEventListener("click", () =>
    withBusy($("rsa-enc-generate"), async () => {
      clearError("rsa-enc-error");
      const bits = Number($("rsa-enc-bits").value);
      try {
        if (!hasSubtle) throw new Error("Web Crypto API is unavailable in this browser.");
        const keys = await subtle.generateKey(
          {
            name: "RSA-OAEP",
            modulusLength: bits,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          },
          true,
          ["encrypt", "decrypt"]
        );
        const [spki, pkcs8] = await Promise.all([
          subtle.exportKey("spki", keys.publicKey),
          subtle.exportKey("pkcs8", keys.privateKey),
        ]);
        state.rsaEncrypt.keys = keys;
        state.rsaEncrypt.bits = bits;
        $("rsa-enc-public").value = arrayBufferToPem(spki, "PUBLIC KEY");
        $("rsa-enc-private").value = arrayBufferToPem(pkcs8, "PRIVATE KEY");
        $("rsa-enc-key-details").hidden = false;
        setPill("rsa-enc-status", `RSA-${bits} key pair ready`, "ok");
        $("rsa-enc-encrypt").disabled = false;
        $("rsa-enc-decrypt").disabled = false;
        rsaEnc.updateCounter();
      } catch (error) {
        showError("rsa-enc-error", describeError(error));
      }
    })
  );

  $("rsa-enc-encrypt").addEventListener("click", () =>
    withBusy($("rsa-enc-encrypt"), async () => {
      clearError("rsa-enc-error");
      const { keys, bits } = state.rsaEncrypt;
      if (!keys) {
        showError("rsa-enc-error", "Generate an RSA key pair first.");
        return;
      }
      try {
        const text = $("rsa-enc-plaintext").value;
        if (!text) {
          throw new Error("Enter a message to encrypt.");
        }
        const bytes = enc.encode(text);
        const max = rsaEnc.maxPlaintextBytes(bits);
        if (bytes.length > max) {
          throw new Error(
            `Message is ${bytes.length} bytes, but RSA-OAEP with SHA-256 on a ${bits}-bit key ` +
              `accepts at most ${max} bytes. Shorten the message or use a larger key.`
          );
        }
        const ciphertext = await subtle.encrypt({ name: "RSA-OAEP" }, keys.publicKey, bytes);
        const b64 = bytesToBase64(new Uint8Array(ciphertext));
        $("rsa-enc-ciphertext").value = b64;
        $("rsa-enc-decrypt-input").value = b64;
        $("rsa-enc-decrypted").value = "";
      } catch (error) {
        showError("rsa-enc-error", describeError(error));
      }
    })
  );

  $("rsa-enc-decrypt").addEventListener("click", () =>
    withBusy($("rsa-enc-decrypt"), async () => {
      clearError("rsa-enc-error");
      const { keys } = state.rsaEncrypt;
      if (!keys) {
        showError("rsa-enc-error", "Generate an RSA key pair first.");
        return;
      }
      try {
        const raw = $("rsa-enc-decrypt-input").value.trim();
        if (!raw) {
          throw new Error("Paste a base64 ciphertext to decrypt.");
        }
        let bytes;
        try {
          bytes = base64ToBytes(raw);
        } catch (error) {
          if (error && error.message === "Input is too large") throw error;
          throw new Error("Ciphertext is not valid base64.");
        }
        const expected = state.rsaEncrypt.bits / 8;
        if (bytes.length !== expected) {
          throw new Error(
            `Ciphertext must be exactly ${expected} bytes for a ${state.rsaEncrypt.bits}-bit RSA key.`
          );
        }
        let plaintext;
        try {
          plaintext = await subtle.decrypt({ name: "RSA-OAEP" }, keys.privateKey, bytes);
        } catch (error) {
          throw new Error(
            "Decryption failed — the ciphertext was modified or was encrypted with a different key."
          );
        }
        $("rsa-enc-decrypted").value = dec.decode(plaintext);
      } catch (error) {
        showError("rsa-enc-error", describeError(error));
      }
    })
  );

  // ==================================================================
  // 2. RSA-PSS sign / verify
  // ==================================================================

  const rsaSign = {
    resetKeys() {
      state.rsaSign.keys = null;
      state.rsaSign.bits = Number($("rsa-sign-bits").value);
      $("rsa-sign-public").value = "";
      $("rsa-sign-private").value = "";
      $("rsa-sign-signature").value = "";
      $("rsa-sign-verify-signature").value = "";
      $("rsa-sign-key-details").hidden = true;
      $("rsa-sign-sign").disabled = true;
      $("rsa-sign-verify").disabled = true;
      setPill("rsa-sign-status", "No key pair yet", "");
      clearError("rsa-sign-error");
      hideResult("rsa-sign-result");
    },
  };

  $("rsa-sign-bits").addEventListener("change", () => rsaSign.resetKeys());
  $("rsa-sign-verify-message").addEventListener("input", () => hideResult("rsa-sign-result"));
  $("rsa-sign-verify-signature").addEventListener("input", () => hideResult("rsa-sign-result"));

  $("rsa-sign-generate").addEventListener("click", () =>
    withBusy($("rsa-sign-generate"), async () => {
      clearError("rsa-sign-error");
      const bits = Number($("rsa-sign-bits").value);
      try {
        if (!hasSubtle) throw new Error("Web Crypto API is unavailable in this browser.");
        const keys = await subtle.generateKey(
          {
            name: "RSA-PSS",
            modulusLength: bits,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          },
          true,
          ["sign", "verify"]
        );
        const [spki, pkcs8] = await Promise.all([
          subtle.exportKey("spki", keys.publicKey),
          subtle.exportKey("pkcs8", keys.privateKey),
        ]);
        state.rsaSign.keys = keys;
        state.rsaSign.bits = bits;
        $("rsa-sign-public").value = arrayBufferToPem(spki, "PUBLIC KEY");
        $("rsa-sign-private").value = arrayBufferToPem(pkcs8, "PRIVATE KEY");
        $("rsa-sign-key-details").hidden = false;
        setPill("rsa-sign-status", `RSA-${bits} key pair ready`, "ok");
        $("rsa-sign-sign").disabled = false;
        $("rsa-sign-verify").disabled = false;
        hideResult("rsa-sign-result");
      } catch (error) {
        showError("rsa-sign-error", describeError(error));
      }
    })
  );

  $("rsa-sign-sign").addEventListener("click", () =>
    withBusy($("rsa-sign-sign"), async () => {
      clearError("rsa-sign-error");
      const { keys } = state.rsaSign;
      if (!keys) {
        showError("rsa-sign-error", "Generate a signing key pair first.");
        return;
      }
      try {
        const message = $("rsa-sign-message").value;
        const signature = await subtle.sign(
          { name: "RSA-PSS", saltLength: 32 },
          keys.privateKey,
          enc.encode(message)
        );
        const b64 = bytesToBase64(new Uint8Array(signature));
        $("rsa-sign-signature").value = b64;
        $("rsa-sign-verify-message").value = message;
        $("rsa-sign-verify-signature").value = b64;
        hideResult("rsa-sign-result");
      } catch (error) {
        showError("rsa-sign-error", describeError(error));
      }
    })
  );

  $("rsa-sign-verify").addEventListener("click", () =>
    withBusy($("rsa-sign-verify"), async () => {
      clearError("rsa-sign-error");
      const { keys } = state.rsaSign;
      if (!keys) {
        showError("rsa-sign-error", "Generate a signing key pair first.");
        return;
      }
      try {
        const message = $("rsa-sign-verify-message").value;
        const raw = $("rsa-sign-verify-signature").value.trim();
        if (!raw) {
          throw new Error("Paste a signature to verify.");
        }
        let signature;
        try {
          signature = base64ToBytes(raw);
        } catch (error) {
          if (error && error.message === "Input is too large") throw error;
          throw new Error("Signature is not valid base64.");
        }
        const expected = state.rsaSign.bits / 8;
        if (signature.length !== expected) {
          throw new Error(
            `Signature must be exactly ${expected} bytes for a ${state.rsaSign.bits}-bit RSA-PSS key.`
          );
        }
        let valid = false;
        try {
          valid = await subtle.verify(
            { name: "RSA-PSS", saltLength: 32 },
            keys.publicKey,
            signature,
            enc.encode(message)
          );
        } catch (error) {
          valid = false;
        }
        setResult(
          "rsa-sign-result",
          valid,
          valid
            ? "✓ Valid signature — the message is authentic and unmodified."
            : "✗ Invalid signature — the message or signature was modified."
        );
      } catch (error) {
        hideResult("rsa-sign-result");
        showError("rsa-sign-error", describeError(error));
      }
    })
  );

  // ==================================================================
  // 3. ECDSA sign / verify
  // ==================================================================

  const ECDSA_HASH = { "P-256": "SHA-256", "P-384": "SHA-384" };

  const ecdsa = {
    signatureBytes(curve) {
      return curve === "P-256" ? 64 : 96;
    },
    resetKeys() {
      state.ecdsa.keys = null;
      state.ecdsa.curve = $("ecdsa-curve").value;
      $("ecdsa-public").value = "";
      $("ecdsa-private").value = "";
      $("ecdsa-signature").value = "";
      $("ecdsa-verify-signature").value = "";
      $("ecdsa-key-details").hidden = true;
      $("ecdsa-sign").disabled = true;
      $("ecdsa-verify").disabled = true;
      setPill("ecdsa-status", "No key pair yet", "");
      $("ecdsa-sig-format").textContent = `r‖s · ${this.signatureBytes(state.ecdsa.curve)} bytes`;
      clearError("ecdsa-error");
      hideResult("ecdsa-result");
    },
  };

  $("ecdsa-curve").addEventListener("change", () => ecdsa.resetKeys());
  $("ecdsa-verify-message").addEventListener("input", () => hideResult("ecdsa-result"));
  $("ecdsa-verify-signature").addEventListener("input", () => hideResult("ecdsa-result"));

  $("ecdsa-generate").addEventListener("click", () =>
    withBusy($("ecdsa-generate"), async () => {
      clearError("ecdsa-error");
      const curve = $("ecdsa-curve").value;
      try {
        if (!hasSubtle) throw new Error("Web Crypto API is unavailable in this browser.");
        const keys = await subtle.generateKey(
          { name: "ECDSA", namedCurve: curve },
          true,
          ["sign", "verify"]
        );
        const [spki, pkcs8] = await Promise.all([
          subtle.exportKey("spki", keys.publicKey),
          subtle.exportKey("pkcs8", keys.privateKey),
        ]);
        state.ecdsa.keys = keys;
        state.ecdsa.curve = curve;
        $("ecdsa-public").value = arrayBufferToPem(spki, "PUBLIC KEY");
        $("ecdsa-private").value = arrayBufferToPem(pkcs8, "PRIVATE KEY");
        $("ecdsa-key-details").hidden = false;
        setPill("ecdsa-status", `${curve} key pair ready`, "ok");
        $("ecdsa-sign").disabled = false;
        $("ecdsa-verify").disabled = false;
        $("ecdsa-sig-format").textContent = `r‖s · ${ecdsa.signatureBytes(curve)} bytes`;
        hideResult("ecdsa-result");
      } catch (error) {
        showError("ecdsa-error", describeError(error));
      }
    })
  );

  $("ecdsa-sign").addEventListener("click", () =>
    withBusy($("ecdsa-sign"), async () => {
      clearError("ecdsa-error");
      const { keys, curve } = state.ecdsa;
      if (!keys) {
        showError("ecdsa-error", "Generate an ECDSA key pair first.");
        return;
      }
      try {
        const message = $("ecdsa-message").value;
        const signature = await subtle.sign(
          { name: "ECDSA", hash: ECDSA_HASH[curve] },
          keys.privateKey,
          enc.encode(message)
        );
        const b64 = bytesToBase64(new Uint8Array(signature));
        $("ecdsa-signature").value = b64;
        $("ecdsa-verify-message").value = message;
        $("ecdsa-verify-signature").value = b64;
        $("ecdsa-sig-format").textContent = `r‖s · ${signature.byteLength} bytes`;
        hideResult("ecdsa-result");
      } catch (error) {
        showError("ecdsa-error", describeError(error));
      }
    })
  );

  $("ecdsa-verify").addEventListener("click", () =>
    withBusy($("ecdsa-verify"), async () => {
      clearError("ecdsa-error");
      const { keys, curve } = state.ecdsa;
      if (!keys) {
        showError("ecdsa-error", "Generate an ECDSA key pair first.");
        return;
      }
      try {
        const message = $("ecdsa-verify-message").value;
        const raw = $("ecdsa-verify-signature").value.trim();
        if (!raw) {
          throw new Error("Paste a signature to verify.");
        }
        let signature;
        try {
          signature = base64ToBytes(raw);
        } catch (error) {
          if (error && error.message === "Input is too large") throw error;
          throw new Error("Signature is not valid base64.");
        }
        const expected = ecdsa.signatureBytes(curve);
        if (signature.length !== expected) {
          throw new Error(
            `Signature must be exactly ${expected} bytes for ${curve} (IEEE P1363 r‖s format).`
          );
        }
        let valid = false;
        try {
          valid = await subtle.verify(
            { name: "ECDSA", hash: ECDSA_HASH[curve] },
            keys.publicKey,
            signature,
            enc.encode(message)
          );
        } catch (error) {
          valid = false;
        }
        setResult(
          "ecdsa-result",
          valid,
          valid
            ? "✓ Valid signature — the message is authentic and unmodified."
            : "✗ Invalid signature — the message or signature was modified."
        );
      } catch (error) {
        hideResult("ecdsa-result");
        showError("ecdsa-error", describeError(error));
      }
    })
  );

  // ==================================================================
  // 4. ECDH key exchange
  // ==================================================================

  const ecdh = {
    sync() {
      const { alice, bob, curve } = state.ecdh;
      const ready = Boolean(alice && bob);
      $("ecdh-derive").disabled = !ready;
      if (ready) {
        setPill("ecdh-status", `${curve} · both key pairs ready`, "ok");
        setPill("ecdh-match", "Ready to derive", "warn");
      } else if (alice || bob) {
        setPill("ecdh-status", `${curve} · waiting for the other key pair`, "warn");
        setPill("ecdh-match", "Waiting for both key pairs", "");
      } else {
        setPill("ecdh-status", "Generate both key pairs to begin", "");
        setPill("ecdh-match", "Waiting for both key pairs", "");
      }
      if (!ready) {
        $("ecdh-alice-secret").value = "";
        $("ecdh-bob-secret").value = "";
      }
    },
    resetAll() {
      state.ecdh.alice = null;
      state.ecdh.bob = null;
      state.ecdh.curve = $("ecdh-curve").value;
      $("ecdh-alice-public").value = "";
      $("ecdh-bob-public").value = "";
      $("ecdh-alice-secret").value = "";
      $("ecdh-bob-secret").value = "";
      setPill("ecdh-alice-status", "No key pair", "");
      setPill("ecdh-bob-status", "No key pair", "");
      clearError("ecdh-error");
      this.sync();
    },
    async generateParty(party) {
      clearError("ecdh-error");
      const curve = state.ecdh.curve;
      if (!hasSubtle) throw new Error("Web Crypto API is unavailable in this browser.");
      const keys = await subtle.generateKey({ name: "ECDH", namedCurve: curve }, true, [
        "deriveBits",
      ]);
      const spki = await subtle.exportKey("spki", keys.publicKey);
      state.ecdh[party] = keys;
      $(`ecdh-${party}-public`).value = arrayBufferToPem(spki, "PUBLIC KEY");
      setPill(`ecdh-${party}-status`, `${curve} key pair ready`, "ok");
      $("ecdh-alice-secret").value = "";
      $("ecdh-bob-secret").value = "";
      this.sync();
    },
  };

  $("ecdh-curve").addEventListener("change", () => ecdh.resetAll());

  $("ecdh-generate-alice").addEventListener("click", () =>
    withBusy($("ecdh-generate-alice"), async () => {
      try {
        await ecdh.generateParty("alice");
      } catch (error) {
        showError("ecdh-error", describeError(error));
      }
    })
  );

  $("ecdh-generate-bob").addEventListener("click", () =>
    withBusy($("ecdh-generate-bob"), async () => {
      try {
        await ecdh.generateParty("bob");
      } catch (error) {
        showError("ecdh-error", describeError(error));
      }
    })
  );

  $("ecdh-derive").addEventListener("click", () =>
    withBusy($("ecdh-derive"), async () => {
      clearError("ecdh-error");
      const { alice, bob, curve } = state.ecdh;
      if (!alice || !bob) {
        showError("ecdh-error", "Generate both key pairs first.");
        return;
      }
      try {
        const bits = curve === "P-256" ? 256 : 384;
        const [aliceBits, bobBits] = await Promise.all([
          subtle.deriveBits(
            { name: "ECDH", public: bob.publicKey },
            alice.privateKey,
            bits
          ),
          subtle.deriveBits(
            { name: "ECDH", public: alice.publicKey },
            bob.privateKey,
            bits
          ),
        ]);
        const aliceHex = bytesToHex(new Uint8Array(aliceBits));
        const bobHex = bytesToHex(new Uint8Array(bobBits));
        $("ecdh-alice-secret").value = aliceHex;
        $("ecdh-bob-secret").value = bobHex;
        const match = aliceHex === bobHex;
        setPill(
          "ecdh-match",
          match ? "✓ Shared secrets match" : "✗ Secrets differ",
          match ? "ok" : "warn"
        );
      } catch (error) {
        showError("ecdh-error", describeError(error));
      }
    })
  );

  // ==================================================================
  // 5. Number theory lab (textbook RSA with BigInt arithmetic)
  // ==================================================================

  const NT_DEFAULTS = { p: "61", q: "53", e: "17", m: "65" };
  const NT_SMALL_PRIMES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];

  function bigIntPow(base, exponent, modulus) {
    let result = 1n;
    let b = ((base % modulus) + modulus) % modulus;
    let exp = exponent;
    while (exp > 0n) {
      if (exp & 1n) result = (result * b) % modulus;
      b = (b * b) % modulus;
      exp >>= 1n;
    }
    return result;
  }

  function bigGcd(a, b) {
    let x = a < 0n ? -a : a;
    let y = b < 0n ? -b : b;
    while (y !== 0n) {
      const next = x % y;
      x = y;
      y = next;
    }
    return x;
  }

  function bigExtendedGcd(a, b) {
    let oldR = a;
    let r = b;
    let oldS = 1n;
    let s = 0n;
    let oldT = 0n;
    let t = 1n;
    while (r !== 0n) {
      const quotient = oldR / r;
      const nextR = oldR - quotient * r;
      oldR = r;
      r = nextR;
      const nextS = oldS - quotient * s;
      oldS = s;
      s = nextS;
      const nextT = oldT - quotient * t;
      oldT = t;
      t = nextT;
    }
    if (oldR < 0n) return [-oldR, -oldS, -oldT];
    return [oldR, oldS, oldT];
  }

  function bigModInverse(a, modulus) {
    const [g, x] = bigExtendedGcd(((a % modulus) + modulus) % modulus, modulus);
    if (g !== 1n) throw new Error(`${a} has no modular inverse modulo ${modulus}.`);
    return ((x % modulus) + modulus) % modulus;
  }

  function bigIsProbablePrime(value) {
    if (value < 2n) return false;
    for (const prime of NT_SMALL_PRIMES) {
      if (value === prime) return true;
      if (value % prime === 0n) return false;
    }
    // Deterministic Miller-Rabin for 64-bit integers with these bases.
    let d = value - 1n;
    let s = 0;
    while (d % 2n === 0n) {
      d /= 2n;
      s += 1;
    }
    for (const base of NT_SMALL_PRIMES) {
      const a = base % value;
      if (a === 0n) continue;
      let x = bigIntPow(a, d, value);
      if (x === 1n || x === value - 1n) continue;
      let passed = false;
      for (let r = 1; r < s; r += 1) {
        x = (x * x) % value;
        if (x === value - 1n) {
          passed = true;
          break;
        }
      }
      if (!passed) return false;
    }
    return true;
  }

  function ntReadInput(id, label) {
    const raw = $(id).value.trim();
    if (!/^\d+$/.test(raw)) {
      throw new Error(`${label} must be a non-negative integer.`);
    }
    return BigInt(raw);
  }

  function ntStep(label, value, ok) {
    const row = document.createElement("div");
    row.className = ok ? "nt-step ok" : "nt-step";
    const left = document.createElement("span");
    left.className = "nt-step-label";
    left.textContent = label;
    const right = document.createElement("span");
    right.className = "nt-step-value";
    right.textContent = value;
    row.append(left, right);
    return row;
  }

  function computeNumberTheory() {
    clearError("nt-error");
    const container = $("nt-steps");
    container.replaceChildren();
    try {
      const p = ntReadInput("nt-p", "p");
      const q = ntReadInput("nt-q", "q");
      const e = ntReadInput("nt-e", "e");
      const m = ntReadInput("nt-m", "m");

      if (p < 3n || q < 3n) throw new Error("p and q must be primes of at least 3.");
      if (p > 1000000000n || q > 1000000000n) {
        throw new Error("Keep p and q below 10^9 so the worked example stays fast and readable.");
      }
      if (!bigIsProbablePrime(p)) throw new Error(`p = ${p} is not prime.`);
      if (!bigIsProbablePrime(q)) throw new Error(`q = ${q} is not prime.`);
      if (p === q) throw new Error("p and q must be distinct primes.");
      if (e < 3n || e % 2n === 0n) throw new Error("e must be an odd integer >= 3.");
      const n = p * q;
      if (m >= n) throw new Error(`Message m must be smaller than n = ${n}.`);
      const phi = (p - 1n) * (q - 1n);
      if (e >= phi) throw new Error(`e must be smaller than φ(n) = ${phi}.`);
      const [g, x, y] = bigExtendedGcd(e, phi);
      if (g !== 1n) throw new Error(`gcd(e, φ(n)) = ${g} ≠ 1 — choose a different e.`);
      const d = bigModInverse(e, phi);
      const c = bigIntPow(m, e, n);
      const recovered = bigIntPow(c, d, n);
      const roundTrip = recovered === m;

      container.append(ntStep("1 · Modulus", `n = p·q = ${p}·${q} = ${n}`));
      container.append(
        ntStep("2 · Euler totient", `φ(n) = (p−1)(q−1) = ${p - 1n}·${q - 1n} = ${phi}`)
      );
      container.append(ntStep("3 · GCD check", `gcd(e, φ(n)) = gcd(${e}, ${phi}) = ${g} ✓`, true));
      container.append(ntStep("4 · Extended Euclid", `${e}·${x} + ${phi}·${y} = ${g}`));
      container.append(
        ntStep(
          "5 · Private exponent",
          `d = e⁻¹ mod φ(n) = ${d}   (e·d mod φ(n) = ${(e * d) % phi})`,
          true
        )
      );
      container.append(ntStep("6 · Public key", `(n, e) = (${n}, ${e})`));
      container.append(ntStep("7 · Encrypt", `c = m^e mod n = ${m}^${e} mod ${n} = ${c}`));
      container.append(ntStep("8 · Decrypt", `m = c^d mod n = ${c}^${d} mod ${n} = ${recovered}`, roundTrip));

      const dp = d % (p - 1n);
      const dq = d % (q - 1n);
      const m1 = bigIntPow(c, dp, p);
      const m2 = bigIntPow(c, dq, q);
      const qinv = bigModInverse(q, p);
      const h = (((qinv * (m1 - m2)) % p) + p) % p;
      const crtMessage = m2 + h * q;
      container.append(ntStep("9 · CRT dp, dq", `dp = d mod (p−1) = ${dp},  dq = d mod (q−1) = ${dq}`));
      container.append(ntStep("10 · CRT m1, m2", `m1 = c^dp mod p = ${m1},  m2 = c^dq mod q = ${m2}`));
      container.append(
        ntStep("11 · CRT combine", `h = ${h};  m = m2 + h·q = ${crtMessage} ✓`, crtMessage === m)
      );
      container.append(
        ntStep(
          "Result",
          roundTrip
            ? `✓ round-trip verified: decrypted m = ${recovered} equals plaintext m = ${m}`
            : "✗ round-trip failed",
          roundTrip
        )
      );
      setPill("nt-result-pill", `n = ${n} · φ = ${phi} · d = ${d}`, roundTrip ? "ok" : "warn");
    } catch (error) {
      setPill("nt-result-pill", "Invalid input", "warn");
      showError("nt-error", error.message || String(error));
    }
  }

  $("nt-compute").addEventListener("click", computeNumberTheory);
  $("nt-reset").addEventListener("click", () => {
    $("nt-p").value = NT_DEFAULTS.p;
    $("nt-q").value = NT_DEFAULTS.q;
    $("nt-e").value = NT_DEFAULTS.e;
    $("nt-m").value = NT_DEFAULTS.m;
    computeNumberTheory();
  });

  // ==================================================================
  // Init
  // ==================================================================

  function init() {
    if (!hasSubtle) {
      $("global-warning").hidden = false;
      document.querySelectorAll(".btn").forEach((button) => {
        button.disabled = true;
      });
    }
    rsaEnc.resetKeys();
    rsaSign.resetKeys();
    ecdsa.resetKeys();
    ecdh.resetAll();
    computeNumberTheory();

    // Deep link, e.g. #ecdh or #tab-ecdsa
    const hash = window.location.hash.replace(/^#/, "");
    if (hash) {
      const id = hash.startsWith("tab-") ? hash : `tab-${hash}`;
      const tab = $(id);
      if (tab && tabs.includes(tab)) activateTab(tab);
    }
  }

  init();
})();
