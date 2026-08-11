import { useState, useCallback, useRef, type DragEvent, type ChangeEvent } from "react";
import { DynamicWalletClient } from "@dynamic-labs-wallet/browser";
import { parseShares, type KeyShare } from "./shares";
import { formatPrivateKey, detectChain, type Chain } from "./encoding";
import "./styles.css";

export default function App() {
  const [share1, setShare1] = useState("");
  const [share2, setShare2] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [password, setPassword] = useState("");
  const [rsaPrivateKey, setRsaPrivateKey] = useState("");
  const [chain, setChain] = useState<Chain>("EVM");
  const [detectedChain, setDetectedChain] = useState<Chain | null>(null);
  const [status, setStatus] = useState<{ type: "error" | "success" | "info"; msg: string } | null>(null);
  const [exporting, setExporting] = useState(false);
  const [dragging, setDragging] = useState<1 | 2 | "rsa" | null>(null);
  const [privateKey, setPrivateKey] = useState<string | null>(null);

  const statusTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showStatus = (type: "error" | "success" | "info", msg: string) => {
    if (statusTimeoutRef.current) clearTimeout(statusTimeoutRef.current);
    setStatus({ type, msg });
    if (type !== "error") {
      statusTimeoutRef.current = setTimeout(() => setStatus(null), 4000);
    }
  };

  const loadFile = useCallback(async (file: File, slot: 1 | 2) => {
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);

      // Auto-select the chain from the share's derivationPath coin type, if present.
      // Only set on a positive detection so loading a file without a path (e.g. a
      // decrypted cloud backup) doesn't clear a chain detected from the other file.
      const detected = detectChain(parsed.derivationPath);
      if (detected) {
        setChain(detected);
        setDetectedChain(detected);
      }

      if (parsed.keyShares?.length >= 2) {
        setShare1(JSON.stringify({ keyShares: [parsed.keyShares[0]] }, null, 2));
        setShare2(JSON.stringify({ keyShares: [parsed.keyShares[1]] }, null, 2));
        const encrypted = typeof parsed.keyShares[0] === "string";
        showStatus("info", `Both shares extracted${encrypted ? " (encrypted)" : ""}${detected ? ` — chain: ${detected}` : ""}`);
        return;
      }

      if (slot === 1) setShare1(text);
      else setShare2(text);
      showStatus("info", `Share ${slot} loaded${detected ? ` — chain: ${detected}` : ""}`);
    } catch {
      showStatus("error", "Failed to read file — must be valid JSON");
    }
  }, []);

  const onDrop = (e: DragEvent, slot: 1 | 2) => {
    e.preventDefault();
    setDragging(null);
    const file = e.dataTransfer.files[0];
    if (file) loadFile(file, slot);
  };

  const onFileInput = (e: ChangeEvent<HTMLInputElement>, slot: 1 | 2) => {
    const file = e.target.files?.[0];
    if (file) loadFile(file, slot);
    e.target.value = "";
  };

  const loadRsaKeyFile = useCallback(async (file: File) => {
    try {
      const text = await file.text();
      setRsaPrivateKey(text);
      showStatus("info", "RSA private key loaded");
    } catch {
      showStatus("error", "Failed to read file");
    }
  }, []);

  const onRsaDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(null);
    const file = e.dataTransfer.files[0];
    if (file) loadRsaKeyFile(file);
  };

  const onRsaFileInput = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) loadRsaKeyFile(file);
    e.target.value = "";
  };

  const handleExport = async () => {
    if (!environmentId.trim()) {
      showStatus("error", "Environment ID is required");
      return;
    }
    if (!share1.trim() || !share2.trim()) {
      showStatus("error", "Both shares are required");
      return;
    }

    setExporting(true);
    setPrivateKey(null);
    showStatus("info", "Decrypting and parsing shares...");

    try {
      const decryptionKey = password || environmentId;
      const rsaKey = rsaPrivateKey.trim() || undefined;

      let result1, result2;
      try {
        result1 = await parseShares(share1, decryptionKey, rsaKey);
      } catch (err) {
        throw new Error(`Share 1: ${err instanceof Error ? err.message : "parse failed"}`);
      }
      try {
        result2 = await parseShares(share2, decryptionKey, rsaKey);
      } catch (err) {
        throw new Error(`Share 2: ${err instanceof Error ? err.message : "parse failed"}`);
      }

      const allShares: KeyShare[] = [...result1.shares, ...result2.shares];
      const derivationPath = result1.derivationPath ?? result2.derivationPath;

      if (allShares.length < 2) {
        showStatus("error", `Only ${allShares.length} share(s) found — need at least 2`);
        return;
      }

      // Prefer the chain derived from the share's derivationPath (authoritative
      // per the SDK's coin-type config); fall back to the dropdown selection.
      const chainToUse = detectChain(derivationPath) ?? chain;
      const detectedFromPath = detectChain(derivationPath);
      if (detectedFromPath && detectedFromPath !== detectedChain) {
        setDetectedChain(detectedFromPath);
      }

      showStatus("info", "Reconstructing private key...");

      // Use Dynamic SDK to reconstruct the private key
      const client = new DynamicWalletClient({ environmentId });

      const sdkShares = allShares.map((s) => ({
        pubkey: s.pubkey,
        secretShare: s.secretShare,
      }));

      const derivationPathStr = derivationPath != null
        ? (typeof derivationPath === "string" ? derivationPath : JSON.stringify(derivationPath))
        : undefined;

      const { derivedPrivateKey } = await client.offlineExportKey({
        chainName: chainToUse,
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        keyShares: sdkShares as any,
        derivationPath: derivationPathStr,
      });

      if (!derivedPrivateKey) {
        throw new Error("Key reconstruction returned null — shares may be invalid");
      }

      setPrivateKey(formatPrivateKey(derivedPrivateKey, chainToUse));
      showStatus("success", "Private key reconstructed successfully");
    } catch (e: unknown) {
      console.error("[offline-export] Export error:", e);
      showStatus("error", e instanceof Error ? e.message : "Export failed");
    } finally {
      setExporting(false);
    }
  };

  const copyToClipboard = () => {
    if (privateKey) {
      navigator.clipboard.writeText(privateKey);
      showStatus("success", "Private key copied to clipboard");
    }
  };

  return (
    <div className="container">
      <div className="card">
        <h1>Offline Export</h1>
        <p className="subtitle">Reconstruct your private key from wallet shares</p>

        {status && <div className={`status ${status.type}`}>{status.msg}</div>}

        <div className="field">
          <label htmlFor="envId">Environment ID</label>
          <input
            id="envId"
            type="text"
            placeholder="Enter your Dynamic environment ID"
            value={environmentId}
            onChange={(e) => setEnvironmentId(e.target.value)}
          />
        </div>

        <div className="field">
          <label htmlFor="pw">Password <span className="optional">(optional)</span></label>
          <input
            id="pw"
            type="password"
            placeholder="For encrypted backups — falls back to environment ID"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>

        <div className="field">
          <div className="share-header">
            <label htmlFor="rsaKey">RSA Private Key (PEM) <span className="optional">(optional)</span></label>
            <label className="upload-btn">
              Upload
              <input type="file" accept=".txt,.pem" onChange={onRsaFileInput} hidden />
            </label>
          </div>
          <div
            className={`drop-zone ${dragging === "rsa" ? "dragging" : ""}`}
            onDragOver={(e) => { e.preventDefault(); setDragging("rsa"); }}
            onDragLeave={() => setDragging(null)}
            onDrop={onRsaDrop}
          >
            <textarea
              id="rsaKey"
              placeholder="Paste PEM-encoded RSA private key — only needed to decrypt a webhook-delivered share"
              value={rsaPrivateKey}
              onChange={(e) => setRsaPrivateKey(e.target.value)}
              rows={4}
            />
            {dragging === "rsa" && <div className="drop-overlay">Drop file here</div>}
          </div>
        </div>

        {([1, 2] as const).map((slot) => {
          const value = slot === 1 ? share1 : share2;
          const setValue = slot === 1 ? setShare1 : setShare2;
          const isDragging = dragging === slot;

          return (
            <div className="field" key={slot}>
              <div className="share-header">
                <label htmlFor={`share${slot}`}>Share {slot}</label>
                <label className="upload-btn">
                  Upload
                  <input
                    type="file"
                    accept=".txt,.json"
                    onChange={(e) => onFileInput(e, slot)}
                    hidden
                  />
                </label>
              </div>
              <div
                className={`drop-zone ${isDragging ? "dragging" : ""}`}
                onDragOver={(e) => { e.preventDefault(); setDragging(slot); }}
                onDragLeave={() => setDragging(null)}
                onDrop={(e) => onDrop(e, slot)}
              >
                <textarea
                  id={`share${slot}`}
                  placeholder={
                    slot === 2
                      ? 'Paste JSON or drag & drop a file\n\ne.g. webhook-delivered server share:\n{\n  "alg": "HYBRID-RSA-AES-256",\n  "kid": "dynamic_rsa_...",\n  "iv": "...",\n  "ct": "...",\n  "tag": "...",\n  "ek": "..."\n}'
                      : "Paste JSON or drag & drop a file"
                  }
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  rows={8}
                />
                {isDragging && <div className="drop-overlay">Drop file here</div>}
              </div>
            </div>
          );
        })}

        <div className="field">
          <label htmlFor="chain">Chain</label>
          {detectedChain ? (
            <div className="detected-value" id="chain">
              {detectedChain} <span className="optional">(auto-detected from shares)</span>
            </div>
          ) : (
            <select id="chain" value={chain} onChange={(e) => setChain(e.target.value as Chain)}>
              <option value="EVM">EVM</option>
              <option value="SVM">SVM</option>
              <option value="SUI">SUI</option>
            </select>
          )}
        </div>

        <button className="export-btn" onClick={handleExport} disabled={exporting}>
          {exporting ? "Reconstructing..." : "Export Private Key"}
        </button>

        {privateKey && (
          <div className="result">
            <label>Private Key</label>
            <div className="private-key-box">
              <code>{privateKey}</code>
              <button className="copy-btn" onClick={copyToClipboard}>Copy</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
