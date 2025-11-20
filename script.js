document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  const passphrase = params.get('antispam') || '';

  // Export to PDF (print)
  const exportBtn = document.getElementById('export-pdf');
  if (exportBtn) {
    exportBtn.addEventListener('click', () => {
      window.print();
    });
  }

  // If no passphrase provided, show a friendly notice and skip loading
  if (!passphrase) {
    const nameEl = document.getElementById('name');
    if (nameEl) {
      nameEl.textContent = 'This CV is hidden behind a passphrase. Please reach out to me to get my CV.';
    }
  
    // Remove sections that would be empty without decrypted data
    exportBtn.remove();
    document.querySelectorAll('.contact, .address-block, .experience-section, .education-section').forEach((el) => el.remove());
    return;
  }

  fetch('cv.enc.json', { cache: 'no-cache' })
    .then((res) => {
      if (!res.ok) throw new Error(`Failed to load encrypted CV: ${res.status}`);
      return res.json();
    })
    .then(async (env) => {
      try {
        const data = await decryptEnvelope(env, passphrase);
        renderCV(data);
      } catch (e) {
        console.error(e);
        const nameEl = document.getElementById('name');
        if (nameEl) nameEl.textContent = 'Error decrypting CV';
      }
    })
    .catch((err) => {
      console.error(err);
      const nameEl = document.getElementById('name');
      if (nameEl) nameEl.textContent = 'Error loading CV';
    });
});

async function decryptEnvelope(env, passphrase) {
  if (!env || env.cipher !== 'AES-256-GCM') {
    throw new Error('Unsupported or missing cipher');
  }

  const nonce = b64ToBytes(env.nonce);
  const ciphertext = b64ToBytes(env.ciphertext);

  const kdf = env.kdf || {};
  const type = (kdf.type || '').toLowerCase();

  let cryptoKey;

  if (type === 'pbkdf2') {
    if (!passphrase) throw new Error('Missing passphrase (?antispam=...)');
    const salt = b64ToBytes(kdf.salt || '');
    const iterations = Number.isFinite(kdf.iterations) ? kdf.iterations : 100000;
    cryptoKey = await deriveKeyPBKDF2(passphrase, salt, iterations);
  } else if (type === 'raw') {
    // Expect ?antispam= to be a 64-hex 32-byte key if envelope uses raw
    if (!passphrase) throw new Error('Missing key (?antispam=...)');
    const keyBytes = hexToBytes(passphrase.trim());
    if (keyBytes.length !== 32) throw new Error('Raw key must be 32 bytes (64 hex chars)');
    cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  } else if (type === 'scrypt') {
    throw new Error('scrypt KDF not supported in browser. Please encrypt using PBKDF2 or raw key.');
  } else {
    throw new Error(`Unsupported kdf type: ${type}`);
  }

  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, tagLength: 128 },
    cryptoKey,
    ciphertext
  );

  const jsonText = new TextDecoder().decode(new Uint8Array(plaintext));
  return JSON.parse(jsonText);
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function hexToBytes(hex) {
  const clean = String(hex).replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('Invalid hex input');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.substr(i, 2), 16);
  }
  return out;
}

async function deriveKeyPBKDF2(passphrase, salt, iterations) {
  const passBytes = new TextEncoder().encode(passphrase);
  const baseKey = await crypto.subtle.importKey(
    'raw',
    passBytes,
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

function renderCV(data) {
  const { official = {}, experience = [], education = [] } = data || {};

  // Name + document title
  const name = (official.name || '').trim();
  const nameEl = document.getElementById('name');
  if (nameEl) nameEl.textContent = name || 'Unnamed';
  if (name) document.title = `CV - ${name}`;

  // Official URL under name (shown in print)
  const urlEl = document.getElementById('official-url');
  if (urlEl) {
    const rawUrl = String(official.url || '').trim();
    if (rawUrl) {
      const href = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
      urlEl.innerHTML = '';
      const a = document.createElement('a');
      a.href = href;
      a.textContent = rawUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      urlEl.appendChild(a);
    } else {
      urlEl.textContent = '';
    }
  }

  // Address
  const addressEl = document.getElementById('address');
  if (addressEl) {
    const addr = (official.address || '').replace(/\r\n/g, '\n').trim();
    addressEl.textContent = addr;
  }

  // Emails (split on " - " or commas)
  const emailsEl = document.getElementById('emails');
  if (emailsEl) {
    const emails = String(official.email || '')
      .split(/\s*-\s*|,\s*/g)
      .map((s) => s.trim())
      .filter(Boolean);

    emailsEl.innerHTML = '';
    emails.forEach((e) => {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = `mailto:${e}`;
      a.textContent = e;
      li.appendChild(a);
      emailsEl.appendChild(li);
    });
  }

  // Cellphone
  const cellEl = document.getElementById('cellphone');
  if (cellEl) {
    const raw = String(official.cellphone || '').trim();
    if (raw) {
      const a = document.createElement('a');
      const tel = raw.replace(/[^\d+]/g, '').replace(/^00/, '+');
      a.href = `tel:${tel}`;
      a.textContent = raw;
      cellEl.innerHTML = '';
      cellEl.appendChild(a);
    } else {
      cellEl.textContent = '';
    }
  }

  // Experience list
  const expContainer = document.getElementById('experience-list');
  if (expContainer) {
    expContainer.innerHTML = '';
    (Array.isArray(experience) ? experience : []).forEach((exp) => {
      expContainer.appendChild(renderExperience(exp));
    });
  }

  // Education list
  const eduContainer = document.getElementById('education-list');
  if (eduContainer) {
    eduContainer.innerHTML = '';
    (Array.isArray(education) ? education : []).forEach((edu) => {
      eduContainer.appendChild(renderEducation(edu));
    });
  }
}

function renderExperience(exp) {
  const article = document.createElement('article');
  article.className = 'experience';

  const head = document.createElement('div');
  head.className = 'item-head';
  if (exp.icon) {
    const img = document.createElement('img');
    img.className = 'icon';
    img.loading = 'lazy';
    img.src = exp.icon;
    img.alt = exp.title ? `${exp.title} icon` : 'icon';
    head.appendChild(img);
  }

  const h3 = document.createElement('h3');
  h3.textContent = exp.title || '';
  head.appendChild(h3);

  article.appendChild(head);

  if (exp.big_quote) {
    const bq = document.createElement('blockquote');
    bq.textContent = exp.big_quote;
    article.appendChild(bq);
  }

  // External URL
  if (exp.url) {
    const url = String(exp.url).trim();
    const href = /^https?:\/\//i.test(url) ? url : `https://${url}`;
    const p = document.createElement('p');
    p.className = 'item-link';
    const a = document.createElement('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = url;
    p.appendChild(a);
    article.appendChild(p);
  }

  // Skills (split comma-separated list, trim, drop empties)
  const skills = String(exp.skills || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (skills.length) {
    const skillsDiv = document.createElement('div');
    skillsDiv.className = 'skills';
    skills.forEach((s) => {
      const tag = document.createElement('span');
      tag.className = 'skill';
      tag.textContent = s;
      skillsDiv.appendChild(tag);
    });
    article.appendChild(skillsDiv);
  }

  // Bullet quotes
  if (Array.isArray(exp.quotes) && exp.quotes.length) {
    const ul = document.createElement('ul');
    ul.className = 'bullets';
    exp.quotes.forEach((q) => {
      const li = document.createElement('li');
      li.textContent = q;
      ul.appendChild(li);
    });
    article.appendChild(ul);
  }

  return article;
}

function renderEducation(edu) {
  const article = document.createElement('article');
  article.className = 'education';

  const head = document.createElement('div');
  head.className = 'item-head';
  if (edu.icon) {
    const img = document.createElement('img');
    img.className = 'icon';
    img.loading = 'lazy';
    img.src = edu.icon;
    img.alt = edu.title ? `${edu.title} icon` : 'icon';
    head.appendChild(img);
  }

  const h3 = document.createElement('h3');
  h3.textContent = edu.title || '';
  head.appendChild(h3);

  article.appendChild(head);

  if (edu.big_quote) {
    const bq = document.createElement('blockquote');
    bq.textContent = edu.big_quote;
    article.appendChild(bq);
  }

  // Skills (comma-separated string)
  const skills = String(edu.skills || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (skills.length) {
    const skillsDiv = document.createElement('div');
    skillsDiv.className = 'skills';
    skills.forEach((s) => {
      const tag = document.createElement('span');
      tag.className = 'skill';
      tag.textContent = s;
      skillsDiv.appendChild(tag);
    });
    article.appendChild(skillsDiv);
  }

  const meta = [];
  if (edu.date) meta.push(edu.date);
  if (edu.location) meta.push(edu.location);
  if (meta.length) {
    const p = document.createElement('p');
    p.className = 'meta';
    p.textContent = meta.join(' - ');
    article.appendChild(p);
  }

  return article;
}
