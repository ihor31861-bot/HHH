import React, { useState, useEffect } from "react";

// Brave SafeKey — рабочая PWA-версия (один файл React компонент)
// Важно: это демонстрационный, локальный и клиентский прототип, предназначенный
// для обучения и личного использования. Для production-решений используйте
// Argon2 (WASM), аппаратные ключи, аудиты безопасности и не храните мастер-пароль.
//
// Функции, реализованные в этом файле:
// - Хранение записей локально (localStorage) в зашифрованном виде (AES-GCM)
// - Производное ключа от мастер-пароля: PBKDF2 (WebCrypto). Для реальной защищённости
//   замените на Argon2id.
// - Кнопка Open → window.open(url) (открывает сайт в новой вкладке)
// - Экспорт / импорт зашифрованного файла (.safekey)
// - Показ пароля после ввода мастер-пароля (разблокировка на короткое время)
// - Простой UX: создать/удалить/поиск записей

// NOTE: WebCrypto работает только в безопасном контексте (HTTPS or localhost)

const STORAGE_KEY = "brave_safekey_blob_v1"; // where encrypted blob is saved
const SALT_KEY = "brave_safekey_salt_v1"; // salt for PBKDF2 (stored raw)

// utilities
function bufToBase64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
function base64ToBuf(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr.buffer;
}

async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  const key = await window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 250000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  return key;
}

async function encryptData(key, dataObj) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const plaintext = enc.encode(JSON.stringify(dataObj));
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    plaintext
  );
  return { iv: bufToBase64(iv), ct: bufToBase64(ciphertext) };
}

async function decryptData(key, iv_b64, ct_b64) {
  const iv = new Uint8Array(base64ToBuf(iv_b64));
  const ctBuf = base64ToBuf(ct_b64);
  const plainBuf = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ctBuf
  );
  const dec = new TextDecoder();
  return JSON.parse(dec.decode(plainBuf));
}

export default function BraveSafeKey() {
  const [entries, setEntries] = useState([]);
  const [query, setQuery] = useState("");
  const [filtered, setFiltered] = useState([]);
  const [showAdd, setShowAdd] = useState(false);
  const [newEntry, setNewEntry] = useState({ name: "", url: "", login: "", pass: "" });

  // unlockedKey is a CryptoKey derived from master password after unlock; null when locked
  const [unlockedKey, setUnlockedKey] = useState(null);
  const [masterPrompt, setMasterPrompt] = useState(false);
  const [masterInput, setMasterInput] = useState("");
  const [salt, setSalt] = useState(null);
  const [revealedId, setRevealedId] = useState(null);
  const [status, setStatus] = useState("");

  useEffect(() => {
    // initial load: check for existing salt or blob
    const s = localStorage.getItem(SALT_KEY);
    if (s) setSalt(base64ToBuf(s));
    const blob = localStorage.getItem(STORAGE_KEY);
    if (!blob) {
      // create empty encrypted store only when user first sets password
      setEntries([]);
    }
  }, []);

  useEffect(() => {
    const q = query.trim().toLowerCase();
    if (!q) setFiltered(entries);
    else setFiltered(entries.filter(e => (e.name + e.url + e.login).toLowerCase().includes(q)));
  }, [query, entries]);

  // derive key and decrypt storage
  const unlockWithPassword = async (password) => {
    try {
      setStatus("Deriving key...");
      let s = localStorage.getItem(SALT_KEY);
      let saltBuf;
      if (!s) {
        // first time — create salt and empty store
        const newSalt = window.crypto.getRandomValues(new Uint8Array(16));
        localStorage.setItem(SALT_KEY, bufToBase64(newSalt));
        saltBuf = newSalt.buffer;
        setSalt(saltBuf);
        const key = await deriveKey(password, newSalt);
        // save empty encrypted store
        const enc = await encryptData(key, []);
        localStorage.setItem(STORAGE_KEY, JSON.stringify(enc));
        setUnlockedKey(key);
        setEntries([]);
        setStatus("Initialized new store.");
        return true;
      } else {
        saltBuf = base64ToBuf(s);
      }
      const key = await deriveKey(password, new Uint8Array(saltBuf));
      // try decrypt
      const blob = localStorage.getItem(STORAGE_KEY);
      if (!blob) {
        setUnlockedKey(key);
        setEntries([]);
        setStatus("Unlocked (empty)");
        return true;
      }
      const parsed = JSON.parse(blob);
      const data = await decryptData(key, parsed.iv, parsed.ct);
      if (!Array.isArray(data)) throw new Error("Invalid store");
      setUnlockedKey(key);
      setEntries(data);
      setStatus("Unlocked successfully");
      return true;
    } catch (e) {
      console.error(e);
      setStatus("Failed to unlock — wrong password or corrupted data.");
      return false;
    }
  };

  const lockStore = () => {
    setUnlockedKey(null);
    setEntries([]);
    setStatus("Locked");
  };

  const saveStore = async (key, dataArr) => {
    if (!key) return;
    const enc = await encryptData(key, dataArr);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(enc));
  };

  const handleAdd = async () => {
    if (!newEntry.name || !newEntry.url) return;
    const id = Math.max(0, ...entries.map(e => e.id || 0)) + 1;
    const e = { id, ...newEntry };
    const newArr = [e, ...entries];
    setEntries(newArr);
    setNewEntry({ name: "", url: "", login: "", pass: "" });
    setShowAdd(false);
    if (unlockedKey) await saveStore(unlockedKey, newArr);
  };

  const removeEntry = async (id) => {
    if (!confirm("Remove entry?")) return;
    const newArr = entries.filter(e => e.id !== id);
    setEntries(newArr);
    if (unlockedKey) await saveStore(unlockedKey, newArr);
  };

  const openUrl = (url) => {
    // open in new tab; user then must paste password manually or use browser autofill
    window.open(url, "_blank");
  };

  const revealPassword = async (entryId) => {
    if (!unlockedKey) {
      setMasterPrompt(true);
      setRevealedId(entryId);
      return;
    }
    setRevealedId(entryId);
    setTimeout(() => setRevealedId(null), 8000);
  };

  const handleMasterConfirm = async () => {
    if (!masterInput) return;
    const ok = await unlockWithPassword(masterInput);
    if (ok) {
      setMasterPrompt(false);
      setMasterInput("");
      // if reveal was requested, reveal
      if (revealedId) setTimeout(() => setRevealedId(revealedId), 200);
    }
  };

  const handleExport = async () => {
    const blob = localStorage.getItem(STORAGE_KEY);
    if (!blob) { alert("Nothing to export — store is empty or locked."); return; }
    const filename = `safekey_export_${new Date().toISOString().replace(/[:.]/g,'-')}.safekey`;
    const file = new Blob([blob], { type: "application/json" });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(file);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setStatus("Export completed (encrypted file)");
  };

  const handleImportFile = async (file) => {
    try {
      const text = await file.text();
      // validate shape
      const parsed = JSON.parse(text);
      if (!parsed.iv || !parsed.ct) throw new Error('Invalid file');
      // save to localStorage
      localStorage.setItem(STORAGE_KEY, text);
      setStatus("Imported encrypted file. Now unlock with your master password.");
      const s = localStorage.getItem(SALT_KEY);
      if (!s) {
        // if no salt exists, keep current salt
      }
    } catch (e) {
      alert("Failed to import file: " + e.message);
    }
  };

  const handleImport = () => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.safekey,application/json';
    input.onchange = () => {
      if (input.files.length) handleImportFile(input.files[0]);
    };
    input.click();
  };

  const handleCreateSample = async () => {
    // helper to initialize with demo entries (only when unlocked)
    const sample = [
      { id: 1, name: 'Example Mail', url: 'https://mail.example.com', login: 'user@example.com', pass: 'secret123' },
    ];
    setEntries(sample);
    if (unlockedKey) await saveStore(unlockedKey, sample);
  };

  return (
    <div className="min-h-screen bg-gray-50 p-6">
      <div className="max-w-4xl mx-auto bg-white rounded-2xl shadow-md overflow-hidden">
        <header className="flex items-center justify-between p-6 border-b">
          <div>
            <h1 className="text-2xl font-semibold">Brave SafeKey — Рабочая версия</h1>
            <p className="text-sm text-gray-500">Локальный зашифрованный менеджер паролей • PBKDF2 + AES-GCM (демо)</p>
          </div>
          <div className="flex items-center gap-3">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Поиск: имя, URL, логин"
              className="px-3 py-2 border rounded-md w-64 text-sm"
            />
            <button onClick={() => setShowAdd(true)} className="px-4 py-2 bg-indigo-600 text-white rounded-md text-sm">Добавить</button>
            <div className="flex gap-2">
              <button onClick={handleImport} className="px-3 py-2 border rounded-md text-sm">Импорт</button>
              <button onClick={handleExport} className="px-3 py-2 border rounded-md text-sm">Экспорт</button>
            </div>
          </div>
        </header>

        <main className="p-6">
          <div className="flex gap-4">
            <div className="flex-1">
              <h2 className="text-lg font-medium mb-3">Сохранённые записи</h2>
              <div className="space-y-3">
                {filtered.length === 0 && (
                  <div className="text-sm text-gray-500">Нет записей (разблокируй или добавь).</div>
                )}

                {filtered.map(e => (
                  <div key={e.id} className="flex items-center justify-between p-3 border rounded-lg relative">
                    <div>
                      <div className="font-semibold">{e.name}</div>
                      <div className="text-xs text-gray-500">{e.url}</div>
                      <div className="text-xs text-gray-600 mt-1">{e.login}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button onClick={() => openUrl(e.url)} className="px-3 py-1 border rounded text-sm">Open</button>
                      <button onClick={() => revealPassword(e.id)} className="px-3 py-1 border rounded text-sm">Show</button>
                      <button onClick={() => removeEntry(e.id)} className="px-3 py-1 text-red-600 rounded text-sm">Remove</button>
                    </div>
                    {revealedId === e.id && (
                      <div className="absolute right-6 top-4 bg-yellow-50 px-3 py-1 rounded text-xs border">{e.pass}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <aside style={{width: 320}}>
              <div className="p-4 border rounded">
                <h3 className="text-sm font-medium">Аккаунт</h3>
                <div className="mt-2 text-sm text-gray-600">{unlockedKey ? 'Unlocked' : 'Locked'}</div>
                <div className="mt-3 flex gap-2">
                  {!unlockedKey ? (
                    <>
                      <button onClick={() => setMasterPrompt(true)} className="px-3 py-2 bg-green-600 text-white rounded text-sm">Разблокировать</button>
                      <button onClick={() => { setMasterPrompt(true); }} className="px-3 py-2 border rounded text-sm">Создать / Инициализировать</button>
                    </>
                  ) : (
                    <button onClick={() => lockStore()} className="px-3 py-2 border rounded text-sm">Заблокировать</button>
                  )}
                </div>

                <div className="mt-6">
                  <h4 className="text-sm font-medium">Быстрые действия</h4>
                  <div className="mt-2 flex flex-col gap-2">
                    <button onClick={handleCreateSample} className="px-3 py-2 border rounded text-sm">Создать пример (demo)</button>
                    <button onClick={() => { localStorage.clear(); setEntries([]); setStatus('Local storage cleared'); }} className="px-3 py-2 text-red-600 rounded text-sm">Очистить локально</button>
                  </div>
                </div>

                <div className="mt-6">
                  <h4 className="text-sm font-medium">Статус</h4>
                  <div className="mt-2 text-xs text-gray-500">{status}</div>
                </div>

                <div className="mt-6 text-xs text-gray-600">
                  <strong>Замечания по безопасности:</strong>
                  <ul className="list-disc pl-5 mt-2">
                    <li>Это демо использует PBKDF2 вместо Argon2 — для production замените на Argon2id.</li>
                    <li>Не храните мастер-пароль в браузере.</li>
                    <li>Экспорт создаёт только зашифрованный файл — без раскрытия секретов.</li>
                  </ul>
                </div>
              </div>
            </aside>
          </div>
        </main>

        <footer className="p-4 border-t text-xs text-gray-500 flex justify-between items-center">
          <div>Локальное зашифрованное хранилище • Без отправки паролей на сервер</div>
          <div>Demo • Не используйте в продакшене без аудита</div>
        </footer>
      </div>

      {/* Add modal */}
      {showAdd && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center p-4">
          <div className="bg-white rounded-lg w-full max-w-lg p-6">
            <h3 className="text-lg font-semibold mb-4">Добавить новую запись</h3>
            <div className="grid grid-cols-1 gap-3">
              <input value={newEntry.name} onChange={e => setNewEntry({...newEntry, name: e.target.value})} placeholder="Имя (напр. GitHub)" className="px-3 py-2 border rounded" />
              <input value={newEntry.url} onChange={e => setNewEntry({...newEntry, url: e.target.value})} placeholder="URL (https://...)" className="px-3 py-2 border rounded" />
              <input value={newEntry.login} onChange={e => setNewEntry({...newEntry, login: e.target.value})} placeholder="Login" className="px-3 py-2 border rounded" />
              <input value={newEntry.pass} onChange={e => setNewEntry({...newEntry, pass: e.target.value})} placeholder="Password (will be encrypted in real app)" className="px-3 py-2 border rounded" />
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <button onClick={() => setShowAdd(false)} className="px-4 py-2 border rounded">Cancel</button>
              <button onClick={handleAdd} className="px-4 py-2 bg-indigo-600 text-white rounded">Save</button>
            </div>
          </div>
        </div>
      )}

      {/* Master password prompt modal */}
      {masterPrompt && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center p-4">
          <div className="bg-white rounded-lg w-full max-w-md p-6">
            <h3 className="text-lg font-semibold mb-2">Master Password</h3>
            <p className="text-sm text-gray-600 mb-4">Введите мастер-пароль для разблокировки (или для инициализации хранилища).</p>
            <input value={masterInput} onChange={e => setMasterInput(e.target.value)} placeholder="Master password" type="password" className="px-3 py-2 border rounded w-full mb-4" />
            <div className="flex justify-between items-center">
              <div className="text-xs text-gray-500">Хранение: локально, зашифровано</div>
              <div className="flex gap-2">
                <button onClick={() => { setMasterPrompt(false); setMasterInput(""); }} className="px-3 py-2 border rounded">Cancel</button>
                <button onClick={handleMasterConfirm} className="px-3 py-2 bg-indigo-600 text-white rounded">Unlock</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
