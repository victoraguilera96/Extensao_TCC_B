/* parser.js
 * Extração de artefatos de e-mail (cabeçalhos, MIME, URLs, IP, autenticação).
 * Carregado tanto pelo content script quanto pelo painel (window.html),
 * para que e-mails capturados ao vivo e amostras .eml usem a mesma lógica.
 */
(function (global) {
  'use strict';

  const MAX_URLS = 5;

  const EXT_RISCO = new Set([
    'zip', 'rar', '7z', 'exe', 'scr', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'bat', 'cmd', 'com',
    'pif', 'lnk', 'iso', 'img', 'msi', 'jar', 'hta', 'html', 'htm', 'svg', 'docm', 'xlsm',
    'pptm', 'dotm', 'xlam', 'one', 'chm'
  ]);

  // Sufixos de dois níveis mais comuns (aproximação da Public Suffix List).
  const SUFIXOS_2NIVEIS = new Set([
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
    'com.au', 'net.au', 'org.au', 'co.jp', 'co.nz', 'co.za', 'com.ar', 'com.mx', 'com.co',
    'com.pt', 'com.cn', 'com.tr', 'co.in', 'com.sg', 'com.hk', 'com.tw', 'co.kr', 'com.ua',
    'com.pe', 'com.ve', 'com.uy', 'com.ec'
  ]);

  const RUIDO_SEMPRE = ['w3.org', 'schemas.xmlsoap.org', 'schemas.microsoft.com'];
  const RUIDO_WEBMAIL = [
    'gstatic.com', 'googleusercontent.com', 'mail.google.com',
    'outlook.live.com', 'outlook.office.com', 'outlook.office365.com', 'aka.ms'
  ];

  const ENCURTADORES = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rebrand.ly',
    'shorturl.at', 'tiny.cc', 'rb.gy', 'buff.ly', 'lnkd.in', 't.ly'
  ]);

  // ---------------------------------------------------------------
  // Utilidades de domínio e IP
  // ---------------------------------------------------------------
  function normalizarDominio(s) {
    return String(s || '').trim().toLowerCase()
      .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
      .split(/[\/?#]/)[0]
      .replace(/^.*@/, '')
      .replace(/:\d+$/, '')
      .replace(/\.$/, '');
  }

  function dominioValido(d) {
    return /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(d);
  }

  function dominioOrganizacional(dominio) {
    const p = String(dominio || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
    if (p.length <= 2) return p.join('.');
    const ult2 = p.slice(-2).join('.');
    return SUFIXOS_2NIVEIS.has(ult2) ? p.slice(-3).join('.') : p.slice(-2).join('.');
  }

  function ipv4Valido(ip) {
    const p = String(ip).split('.');
    return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && Number(x) <= 255);
  }

  function ipv6Valido(ip) {
    return typeof ip === 'string' && ip.includes(':') && ip.length <= 45 &&
      /^[0-9a-f:]+(?:\.\d{1,3}\.\d{1,3}\.\d{1,3})?$/i.test(ip);
  }

  function ipValido(ip) { return ipv4Valido(ip) || ipv6Valido(ip); }

  function ipv4Publico(ip) {
    if (!ipv4Valido(ip)) return false;
    const [a, b, c] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 192 && b === 0 && c === 0) return false;
    return true;
  }

  function ipv6Publico(ip) {
    if (!ipv6Valido(ip)) return false;
    const s = ip.toLowerCase();
    if (s === '::' || s === '::1') return false;
    if (/^fe[89ab]/.test(s) || /^f[cd]/.test(s)) return false;
    return true;
  }

  function ipPublico(ip) { return ipv4Publico(ip) || ipv6Publico(ip); }

  // ---------------------------------------------------------------
  // Decodificação (Quoted-Printable, Base64, RFC 2047)
  // ---------------------------------------------------------------
  function qpParaBytes(s) {
    s = s.replace(/=\n/g, '');
    const saida = [];
    const enc = new TextEncoder();
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '=' && /^[0-9A-Fa-f]{2}$/.test(s.substr(i + 1, 2))) {
        saida.push(parseInt(s.substr(i + 1, 2), 16));
        i += 2;
      } else if (s.charCodeAt(i) < 128) {
        saida.push(s.charCodeAt(i));
      } else {
        enc.encode(c).forEach(b => saida.push(b));
      }
    }
    return new Uint8Array(saida);
  }

  function decodificarBytes(bytes, charset) {
    const cs = String(charset || 'utf-8').replace(/["']/g, '').trim().toLowerCase() || 'utf-8';
    try { return new TextDecoder(cs, { fatal: false }).decode(bytes); }
    catch (e) { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); }
  }

  function decodificarCorpo(corpo, cte, charset) {
    cte = String(cte || '').toLowerCase().trim();
    if (cte === 'base64') {
      try {
        const bin = atob(corpo.replace(/[^A-Za-z0-9+/=]/g, ''));
        return decodificarBytes(Uint8Array.from(bin, c => c.charCodeAt(0)), charset);
      } catch (e) { return corpo; }
    }
    if (cte === 'quoted-printable') return decodificarBytes(qpParaBytes(corpo), charset);
    return corpo;
  }

  function decodificarPalavrasMime(s) {
    if (!s) return '';
    return String(s)
      .replace(/(\?=)\s+(=\?)/g, '$1$2')
      .replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (m, cs, enc, txt) => {
        try {
          const bytes = enc.toLowerCase() === 'b'
            ? Uint8Array.from(atob(txt), c => c.charCodeAt(0))
            : qpParaBytes(txt.replace(/_/g, ' '));
          return decodificarBytes(bytes, cs);
        } catch (e) { return m; }
      });
  }

  function decodificarEntidadesHtml(s) {
    return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e) => {
      e = e.toLowerCase();
      if (e === 'amp') return '&';
      if (e === 'lt') return '<';
      if (e === 'gt') return '>';
      if (e === 'quot') return '"';
      if (e === 'apos') return "'";
      const cp = e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      try { return String.fromCodePoint(cp); } catch (err) { return m; }
    });
  }

  // ---------------------------------------------------------------
  // Cabeçalhos e MIME
  // ---------------------------------------------------------------
  function normalizarQuebras(t) { return String(t || '').replace(/\r\n?/g, '\n'); }

  function separar(txt) {
    if (txt.startsWith('\n')) return ['', txt.slice(1)];
    const i = txt.search(/\n[ \t]*\n/);
    if (i < 0) return [txt, ''];
    const m = txt.slice(i).match(/^\n[ \t]*\n/);
    return [txt.slice(0, i), txt.slice(i + m[0].length)];
  }

  function parseCabecalhos(bloco) {
    const lista = [];
    for (const linha of bloco.split('\n')) {
      if (/^[ \t]/.test(linha) && lista.length) {
        lista[lista.length - 1].valor += ' ' + linha.trim();
      } else {
        const m = linha.match(/^([A-Za-z0-9!#$%&'*+.^_`|~-]+):[ \t]*(.*)$/);
        if (m) lista.push({ nome: m[1].toLowerCase(), valor: m[2] });
      }
    }
    return lista;
  }

  const obter = (h, nome) => { const x = h.find(i => i.nome === nome); return x ? x.valor : ''; };
  const obterTodos = (h, nome) => h.filter(i => i.nome === nome).map(i => i.valor);

  function nomeArquivo(disp, ct) {
    const m = disp.match(/filename\*?\s*=\s*(?:"([^"]*)"|([^;\s]+))/i) ||
              ct.match(/\bname\*?\s*=\s*(?:"([^"]*)"|([^;\s]+))/i);
    if (!m) return '';
    let v = m[1] || m[2] || '';
    const r2231 = v.match(/^[^']*'[^']*'(.*)$/);
    if (r2231) { try { v = decodeURIComponent(r2231[1]); } catch (e) { /* mantém */ } }
    return decodificarPalavrasMime(v);
  }

  function parseMensagem(txt, prof) {
    prof = prof || 0;
    const [cab, corpo] = separar(txt);
    const headers = parseCabecalhos(cab);
    const ct = obter(headers, 'content-type') || 'text/plain';
    const tipo = ct.split(';')[0].trim().toLowerCase();
    const cte = obter(headers, 'content-transfer-encoding');
    const disp = obter(headers, 'content-disposition');
    const nome = nomeArquivo(disp, ct);
    const resultado = { headers, folhas: [] };

    if (tipo.startsWith('multipart/') && prof < 8) {
      const b = ct.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
      if (b) {
        const pedacos = corpo.split('--' + (b[1] || b[2]));
        for (let i = 1; i < pedacos.length; i++) {
          let p = pedacos[i];
          if (p.startsWith('--')) break;
          p = p.replace(/^[ \t]*\n/, '');
          resultado.folhas.push(...parseMensagem(p, prof + 1).folhas);
        }
        return resultado;
      }
    }

    if (tipo === 'message/rfc822' && prof < 8) {
      if (nome) resultado.folhas.push({ tipo, nome, texto: '', anexo: true });
      resultado.folhas.push(...parseMensagem(corpo, prof + 1).folhas);
      return resultado;
    }

    const ehTexto = tipo.startsWith('text/');
    const ehAnexoExplicito = /^\s*attachment/i.test(disp);
    const charset = (ct.match(/charset\s*=\s*"?([^";\s]+)/i) || [])[1];
    resultado.folhas.push({
      tipo,
      nome,
      texto: ehTexto && !ehAnexoExplicito ? decodificarCorpo(corpo, cte, charset) : '',
      anexo: ehAnexoExplicito || (!!nome && !ehTexto)
    });
    return resultado;
  }

  // ---------------------------------------------------------------
  // Extração de campos
  // ---------------------------------------------------------------
  function dominioDoEndereco(valor) {
    if (!valor) return '';
    const m = valor.match(/<[^<>@\s]*@([^<>\s]+)>/) || valor.match(/@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    return m ? m[1].toLowerCase().replace(/\.$/, '') : '';
  }

  function pegarMetodo(texto, metodo) {
    const m = texto.match(new RegExp('(?:^|[;\\s(])' + metodo + '=([a-z]+)', 'i'));
    return m ? m[1].toLowerCase() : '';
  }

  // ---------------------------------------------------------------
  // Authentication-Results: filtro pelo authserv-id (RFC 8601)
  // ---------------------------------------------------------------
  // Qualquer remetente pode escrever um Authentication-Results falso com "spf=pass". Só vale o
  // cabeçalho gravado pelo servidor que recebeu a mensagem: o authserv-id (nome do servidor no
  // início do valor) precisa ser do mesmo provedor do Received mais recente, que fica no topo
  // e é escrito pelo receptor, fora do alcance do remetente.
  const DOMINIOS_MICROSOFT = new Set([
    'outlook.com', 'office365.com', 'microsoft.com', 'exchangelabs.com', 'hotmail.com', 'live.com'
  ]);

  function provedorDoHost(host) {
    const org = dominioOrganizacional(String(host || '').toLowerCase());
    if (DOMINIOS_MICROSOFT.has(org)) return 'microsoft';
    return org === 'google.com' ? 'google' : org;
  }

  // Provedor do primeiro Received (de cima para baixo) com nome público no "by".
  // Pula IPs e nomes internos (localhost, servidor.local), que não identificam o provedor.
  function provedorReceptor(h) {
    for (const r of obterTodos(h, 'received')) {
      const por = ((r.replace(/\([^()]*\)/g, ' ').match(/(?:^|\s)by\s+([^\s;]+)/i) || [])[1] || '')
        .toLowerCase().replace(/\.$/, '');
      if (!dominioValido(por) || ipv4Valido(por)) continue;
      if (/\.(local|localdomain|lan|internal|intranet|corp|home|arpa)$/.test(por)) continue;
      return provedorDoHost(por);
    }
    return '';
  }

  // "mx.google.com; dkim=pass ..." → "mx.google.com". Vazio quando o valor já começa pelos resultados.
  function lerAuthservId(valor) {
    const inicio = valor.replace(/\([^()]*\)/g, ' ').split(';')[0].trim();
    if (/^[a-z0-9-]+(?:\/\d+)?\s*=/i.test(inicio)) return '';
    return inicio.split(/\s+/)[0].replace(/^"|"$/g, '').toLowerCase().replace(/\.$/, '');
  }

  const metodosDe = (valor) =>
    [...valor.replace(/\([^()]*\)/g, ' ').matchAll(/(?:^|[;\s])(spf|dkim|dmarc|arc)=/gi)].map(m => m[1].toLowerCase());

  function filtrarAuthResults(h) {
    const receptor = provedorReceptor(h);
    // O Outlook às vezes grava o valor inteiro como palavra codificada (=?utf-8?B?...?=).
    const todos = obterTodos(h, 'authentication-results')
      .map(v => { const valor = decodificarPalavrasMime(v); return { valor, id: lerAuthservId(valor) }; });

    const confiaveis = todos.filter(({ id }) => {
      // A Microsoft omite o authserv-id; sem ele, só vale se a própria Microsoft recebeu a mensagem.
      if (!id) return receptor === 'microsoft';
      // Sem Received utilizável (amostra com cabeçalhos cortados) não há com o que comparar.
      return !receptor || provedorDoHost(id) === receptor;
    });

    // O receptor grava no topo, então vale o primeiro. Alguns provedores (ex.: Proton) gravam um
    // cabeçalho por método: os seguintes, com o mesmo id, só acrescentam métodos ainda não vistos.
    // Google e Microsoft usam um único cabeçalho, e neles nada é acrescentado.
    const usados = confiaveis.slice(0, 1);
    if (usados.length && receptor !== 'google' && receptor !== 'microsoft') {
      const vistos = new Set(metodosDe(usados[0].valor));
      for (const ar of confiaveis.slice(1)) {
        const metodos = metodosDe(ar.valor);
        if (ar.id !== usados[0].id || !metodos.length || metodos.some(m => vistos.has(m))) continue;
        metodos.forEach(m => vistos.add(m));
        usados.push(ar);
      }
    }

    return {
      receptor,
      texto: usados.map(x => x.valor).join(' ; '),
      servidor: usados.length ? (usados[0].id || 'Microsoft (sem authserv-id)') : '',
      ignorados: todos.length - usados.length
    };
  }

  // Received-SPF também pode ser forjado. O servidor aparece em "pass (google.com: domain of ...)"
  // ou em "receiver=..."; vale o primeiro que for do provedor receptor.
  function filtrarReceivedSpf(h, receptor) {
    return obterTodos(h, 'received-spf').find(v => {
      const host = (v.match(/^\s*[a-z]+\s*\(\s*([a-z0-9.-]+)\s*:/i) || v.match(/\breceiver=([a-z0-9.-]+)/i) || [])[1];
      return !!host && (!receptor || provedorDoHost(host) === receptor);
    }) || '';
  }

  function escolherIp(h, arTexto, rspf) {
    let m = arTexto.match(/smtp\.client-ip=([0-9.]+)/i) || arTexto.match(/sender IP is ([0-9.]+)/i);
    if (m && ipv4Publico(m[1])) return { ip: m[1], fonte: 'Authentication-Results' };

    m = rspf.match(/client-ip=([0-9.]+)/i) || rspf.match(/designates? ([0-9.]+) as/i);
    if (m && ipv4Publico(m[1])) return { ip: m[1], fonte: 'Received-SPF' };

    for (const r of obterTodos(h, 'received')) {
      const parteFrom = r.split(/\sby\s/i)[0];
      const v4 = (parteFrom.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).find(ipv4Publico);
      if (v4) return { ip: v4, fonte: 'Received' };
      const v6 = parteFrom.match(/\[(?:IPv6:)?([0-9a-f]*:[0-9a-f:.]+)\]/i);
      if (v6 && ipv6Publico(v6[1])) return { ip: v6[1], fonte: 'Received' };
    }

    for (const nome of ['x-originating-ip', 'x-sender-ip']) {
      const v = obter(h, nome).replace(/[\[\]\s]/g, '');
      if (ipPublico(v)) return { ip: v, fonte: nome.toUpperCase() };
    }
    return { ip: '', fonte: '' };
  }

  function desembrulharUrl(u) {
    for (let i = 0; i < 2; i++) {
      try {
        const url = new URL(u);
        const h = url.hostname.toLowerCase();
        let alvo = null;
        if (h.endsWith('safelinks.protection.outlook.com')) alvo = url.searchParams.get('url');
        else if ((h === 'www.google.com' || h === 'google.com') && url.pathname === '/url') {
          alvo = url.searchParams.get('q') || url.searchParams.get('url');
        }
        if (alvo && /^https?:\/\//i.test(alvo)) u = alvo; else break;
      } catch (e) { break; }
    }
    return u;
  }

  function ehRuido(host, listaExtra) {
    return RUIDO_SEMPRE.concat(listaExtra).some(d => host === d || host.endsWith('.' + d));
  }

  // Mesma normalização para os links coletados e para os textos de link (extrairTextosLinks).
  function normalizarHref(bruto) {
    if (!bruto) return '';
    const u = decodificarEntidadesHtml(bruto).replace(/\s+/g, '').replace(/[.,;:!?)\]]+$/, '');
    return /^https?:\/\//i.test(u) ? desembrulharUrl(u) : '';
  }

  // Links que executam código ou abrem conteúdo local ao clicar. O navegador ignora
  // espaços, tabulações e quebras dentro do esquema ("java\tscript:"), então o teste também.
  const ESQUEMAS_PERIGOSOS = /^(javascript|vbscript|data|file):/i;
  const MAX_PERIGOSOS = 5;

  function normalizarPerigoso(bruto) {
    if (!bruto) return '';
    const u = decodificarEntidadesHtml(bruto).replace(/[\u0000-\u0020\u007f]+/g, '');
    return ESQUEMAS_PERIGOSOS.test(u) ? u.slice(0, 500) : '';
  }

  function extrairLinksPerigosos(folhas) {
    const vistos = new Set();
    for (const f of folhas) {
      if (f.anexo || f.tipo !== 'text/html' || !f.texto) continue;
      const re = /\b(?:href|action|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
      let m;
      while ((m = re.exec(f.texto)) && vistos.size < MAX_PERIGOSOS) {
        const u = normalizarPerigoso(grupoAttr(m, 1));
        if (u) vistos.add(u);
      }
    }
    return [...vistos];
  }

  const grupoAttr = (m, i) => (m[i] !== undefined ? m[i] : (m[i + 1] !== undefined ? m[i + 1] : m[i + 2]));

  function extrairUrls(folhas, modoPagina) {
    const achados = [];
    for (const f of folhas) {
      if (f.anexo || !f.texto) continue;
      if (f.tipo === 'text/html') {
        const re = /\b(?:href|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
        let m;
        while ((m = re.exec(f.texto))) achados.push(grupoAttr(m, 1));
      } else if (f.tipo === 'text/plain') {
        (f.texto.match(/https?:\/\/[^\s<>"'`\\^|{}\[\]()]+/gi) || []).forEach(u => achados.push(u));
      }
    }

    const vistos = new Set();
    const urls = [];
    for (const bruto of achados) {
      const u = normalizarHref(bruto);
      if (!u) continue;
      let host;
      try { host = new URL(u).hostname.toLowerCase(); } catch (e) { continue; }
      if (ehRuido(host, modoPagina ? RUIDO_WEBMAIL : [])) continue;
      if (vistos.has(u)) continue;
      vistos.add(u);
      urls.push(u);
      if (urls.length >= MAX_URLS) break;
    }
    return urls;
  }

  // Texto visível de cada link do HTML (ex.: "Acesse loja.vivo.com.br"), para comparar
  // o que o e-mail mostra com o destino real. Só para as URLs já selecionadas.
  function extrairTextosLinks(folhas, urls) {
    const alvo = new Set(urls);
    const mapa = {};
    for (const f of folhas) {
      if (f.anexo || f.tipo !== 'text/html' || !f.texto) continue;
      const re = /<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi;
      let m;
      while ((m = re.exec(f.texto))) {
        const h = m[1].match(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
        if (!h) continue;
        const bruto = grupoAttr(h, 1);
        const u = normalizarHref(bruto) || normalizarPerigoso(bruto);
        if (!alvo.has(u)) continue;
        const txt = decodificarEntidadesHtml(m[2].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 120);
        if (!txt) continue;
        const lista = mapa[u] || (mapa[u] = []);
        if (!lista.includes(txt) && lista.length < 3) lista.push(txt);
      }
    }
    return mapa;
  }

  // Caminho do e-mail pelos cabeçalhos Received, em ordem cronológica (o mais antigo primeiro).
  // Cada salto: servidor que entregou (de + ip), servidor que recebeu (por) e o horário.
  function extrairRota(h) {
    return obterTodos(h, 'received').slice(0, 15).reverse().map((r) => {
      const pos = r.lastIndexOf(';');
      const corpo = pos >= 0 ? r.slice(0, pos) : r;
      const t = pos >= 0 ? Date.parse(r.slice(pos + 1).replace(/\([^)]*\)/g, '').trim()) : NaN;
      const parteFrom = corpo.split(/\sby\s/i)[0];
      const de = (parteFrom.match(/^\s*from\s+(\S+)/i) || [])[1] || '';
      const por = (corpo.match(/\sby\s+([^\s;()]+)/i) || [])[1] || '';

      // IPs entre colchetes/parênteses; prefere o primeiro público (o HELO pode ser [127.0.1.1]).
      const cands = (parteFrom.match(/[\[(](?:IPv6:)?[0-9a-f:.]+[\])]/gi) || [])
        .map(c => c.replace(/^[\[(](?:IPv6:)?/i, '').replace(/[\])]$/, ''))
        .filter(ipValido);
      let ip = cands.find(ipPublico) || cands[0] || '';
      if (!ip) ip = (parteFrom.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).find(ipv4Valido) || '';

      return { de: de.slice(0, 120), ip, por: por.slice(0, 120), data: isNaN(t) ? null : t };
    });
  }

  // Extensões que, no fim do caminho de um link, indicam download de arquivo perigoso.
  // (.html/.htm/.svg ficam de fora: no link são páginas comuns.)
  const EXT_DOWNLOAD = new Set([
    'exe', 'scr', 'msi', 'msix', 'appx', 'com', 'pif', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'bat', 'cmd', 'ps1',
    'jar', 'apk', 'zip', 'rar', '7z', 'gz', 'tgz', 'iso', 'img', 'vhd', 'vhdx', 'lnk', 'hta', 'dmg', 'pkg',
    'docm', 'xlsm', 'pptm', 'one', 'chm', 'cab'
  ]);

  // Código ou marcação dentro da URL (já decodificada de %xx).
  const RE_CODIGO = /<\s*(script|iframe|img|svg|object|embed)\b|javascript\s*:|vbscript\s*:|\bon(error|load|mouseover|focus|click)\s*=|\beval\s*\(|document\s*\.\s*(cookie|location|write)|window\s*\.\s*location|String\s*\.\s*fromCharCode|\batob\s*\(/i;

  function decodificarRepetido(s) {
    let t = s;
    for (let i = 0; i < 3; i++) {
      try { const d = decodeURIComponent(t); if (d === t) break; t = d; } catch (e) { break; }
    }
    return t;
  }

  // Parâmetro em base64 que decodifica para texto com link ou código (evita marcar tokens comuns).
  function base64Suspeito(valor) {
    if (valor.length < 40 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(valor)) return '';
    try {
      let b = valor.replace(/-/g, '+').replace(/_/g, '/');
      while (b.length % 4) b += '=';
      const txt = atob(b);
      const legiveis = (txt.match(/[\x20-\x7e]/g) || []).length;
      if (legiveis / txt.length < 0.9) return '';
      return /https?:\/\/|<\s*\w|javascript:|script|eval\(/i.test(txt) ? txt.slice(0, 60) : '';
    } catch (e) { return ''; }
  }

  function sinaisUrl(u) {
    const sinais = [];
    const add = (codigo, texto, gravidade) => sinais.push({ codigo, texto, gravidade });
    try {
      const url = new URL(u);
      const h = url.hostname.toLowerCase();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^\[[0-9a-f:]+\]$/i.test(h) || /^0x[0-9a-f]+$/i.test(h)) {
        add('ip', 'host é um endereço IP', 'media');
      }
      if (h.split('.').some(p => p.startsWith('xn--'))) add('punycode', 'domínio com punycode (possível homógrafo)', 'alta');
      if (ENCURTADORES.has(h)) add('encurtador', 'encurtador de URL (destino oculto)', 'media');
      if (url.username || url.password) add('credenciais', 'credenciais embutidas na URL', 'alta');
      if (h.split('.').length >= 5) add('subdominios', 'excesso de subdomínios', 'media');

      // Código no link: no caminho, na consulta ou no fragmento, mesmo codificado (%3Cscript).
      const resto = decodificarRepetido(url.pathname + url.search + url.hash);
      const cod = resto.match(RE_CODIGO);
      if (cod) add('codigo', `código embutido no link (${cod[0].replace(/\s+/g, '').slice(0, 24)})`, 'alta');
      for (const [chave, valor] of url.searchParams) {
        const dec = base64Suspeito(valor);
        if (dec) { add('base64', `parâmetro "${chave.slice(0, 20)}" em base64 com link ou código`, 'alta'); break; }
      }

      // Download direto: extensão perigosa no último trecho do caminho.
      const ultimo = decodificarRepetido(url.pathname).split('/').pop() || '';
      const ext = ultimo.includes('.') ? ultimo.split('.').pop().toLowerCase() : '';
      if (EXT_DOWNLOAD.has(ext)) add('download', `download direto de arquivo .${ext}`, 'alta');

      if (url.protocol === 'http:') add('http', 'sem HTTPS (conexão não criptografada)', 'media');
      if (url.port && url.port !== '80' && url.port !== '443') add('porta', `porta incomum (:${url.port})`, 'media');
    } catch (e) { /* URL inválida */ }
    return sinais;
  }

  // Esquemas perigosos (javascript:, data:, vbscript:, file:) e o que fazem ao clicar.
  function sinalEsquema(u) {
    const esquema = (String(u).match(ESQUEMAS_PERIGOSOS) || [])[1];
    if (!esquema) return null;
    const oQueFaz = {
      javascript: 'executa código ao clicar', vbscript: 'executa código ao clicar (Internet Explorer)',
      data: 'abre uma página ou arquivo embutido no próprio link', file: 'abre arquivo do computador ou da rede'
    }[esquema.toLowerCase()];
    return { codigo: 'esquema', esquema: esquema.toLowerCase(), texto: `esquema ${esquema.toLowerCase()}: ${oQueFaz}`, gravidade: 'alta' };
  }

  function localizarInicio(raw) {
    const m = raw.match(/^(?:Delivered-To|Received|Return-Path|X-Received|ARC-Seal|Authentication-Results|Received-SPF|DKIM-Signature|X-Google-DKIM-Signature):/mi);
    return m ? m.index : 0;
  }

  /**
   * @param {string} rawIn   texto bruto do e-mail (RFC 5322) ou texto de uma página "mostrar original"
   * @param {{origem?: 'eml'|'pagina'}} opcoes
   */
  function analisarEmail(rawIn, opcoes) {
    opcoes = opcoes || {};
    const origem = opcoes.origem === 'eml' ? 'eml' : 'pagina';
    let raw = normalizarQuebras(rawIn);
    if (origem === 'pagina') raw = raw.slice(localizarInicio(raw));

    const msg = parseMensagem(raw, 0);
    const h = msg.headers;

    const de = decodificarPalavrasMime(obter(h, 'from'));
    const dominioDe = dominioDoEndereco(de);
    // Só o que o servidor receptor gravou; cabeçalhos de outros servidores são ignorados.
    const ar = filtrarAuthResults(h);
    const arTexto = ar.texto;
    const receivedSpf = filtrarReceivedSpf(h, ar.receptor);
    // Remove comentários entre parênteses (ex.: o resumo "arc=pass (i=1 spf=pass ...)"),
    // que descrevem saltos anteriores e não o resultado deste servidor.
    const arSemComentarios = arTexto.replace(/\([^()]*\)/g, ' ');

    let dominioMailFrom = dominioDoEndereco(obter(h, 'return-path'));
    if (!dominioMailFrom) {
      const mf = arTexto.match(/smtp\.mailfrom=(?:[^@\s;]*@)?([a-z0-9.-]+\.[a-z]{2,})/i);
      if (mf) dominioMailFrom = mf[1].toLowerCase();
    }

    // SPF / DKIM / DMARC conforme registrado pelo servidor receptor
    const spf = pegarMetodo(arSemComentarios, 'spf') ||
      ((receivedSpf.match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)/i) || [])[1] || '').toLowerCase();
    const dmarc = pegarMetodo(arSemComentarios, 'dmarc');
    const dmarcPolitica = ((arTexto.match(/dmarc=[a-z]+\s*\(\s*p=([a-z]+)/i) || [])[1] || '').toLowerCase();

    const dkimLista = [];
    const reDkim = /(?:^|[;\s])dkim=([a-z]+)([^;]*)/gi;
    let mm;
    while ((mm = reDkim.exec(arSemComentarios))) {
      const resto = mm[2];
      const dTag = (resto.match(/header\.d=([^\s;]+)/i) || [])[1] || '';
      const iTag = (resto.match(/header\.i=([^\s;]+)/i) || [])[1] || '';
      dkimLista.push({
        res: mm[1].toLowerCase(),
        d: (dTag || iTag.replace(/^.*@/, '')).toLowerCase(),
        s: (resto.match(/header\.s=([^\s;]+)/i) || [])[1] || ''
      });
    }
    const dkimEscolhido = dkimLista.find(x => x.res === 'pass') || dkimLista[0] || null;

    let dkimSelector = dkimEscolhido ? dkimEscolhido.s : '';
    let dkimDominio = dkimEscolhido ? dkimEscolhido.d : '';
    const assinatura = obterTodos(h, 'dkim-signature')[0] || '';
    if (!dkimSelector) dkimSelector = (assinatura.match(/(?:^|;)\s*s=([^;\s]+)/) || [])[1] || '';
    if (!dkimDominio) dkimDominio = ((assinatura.match(/(?:^|;)\s*d=([^;\s]+)/) || [])[1] || '').toLowerCase();

    const { ip, fonte: ipFonte } = escolherIp(h, arTexto, receivedSpf);

    const anexos = msg.folhas
      .filter(f => f.anexo && f.nome)
      .map(f => {
        const ext = (f.nome.split('.').pop() || '').toLowerCase();
        return { nome: f.nome, risco: EXT_RISCO.has(ext) };
      });

    const urls = extrairUrls(msg.folhas, origem === 'pagina');
    const linksPerigosos = extrairLinksPerigosos(msg.folhas);

    return {
      origem,
      assunto: decodificarPalavrasMime(obter(h, 'subject')).slice(0, 200),
      de: de.slice(0, 200),
      dominio: dominioDe || dominioMailFrom,
      dominioDe,
      dominioMailFrom,
      dominioReplyTo: dominioDoEndereco(obter(h, 'reply-to')),
      ip,
      ipFonte,
      urls,
      linksPerigosos,
      textosLinks: extrairTextosLinks(msg.folhas, urls.concat(linksPerigosos)),
      rota: extrairRota(h),
      spfHeader: spf,
      dkimStatusHeader: dkimEscolhido ? dkimEscolhido.res : '',
      dkimSelector,
      dkimDominio,
      dmarcHeader: dmarc,
      dmarcPolitica,
      authServidor: ar.servidor.slice(0, 120),
      authIgnorados: ar.ignorados,
      anexos
    };
  }

  const API = {
    MAX_URLS, analisarEmail, sinaisUrl, sinalEsquema, normalizarDominio, dominioValido, dominioOrganizacional,
    ipValido, ipPublico, desembrulharUrl
  };
  global.SOCParser = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
})(typeof globalThis !== 'undefined' ? globalThis : this);
