'use strict';
// options.js: página de Opções. Guarda as chaves e o modelo em storage.local
// (chave 'configuracoes'), lidas pelo painel (window.js) ao abrir e quando mudam.

const api = typeof browser !== 'undefined' ? browser : chrome;
const CHAVE_CONFIG = 'configuracoes';
const $ = (id) => document.getElementById(id);
const MODELO_PADRAO = (typeof CONFIG !== 'undefined' && CONFIG.GEMINI_MODELO) || 'gemini-3.5-flash-lite';
const AGENTE_PADRAO = (typeof CONFIG !== 'undefined' && CONFIG.AGENTE_ID) || 'antigravity-preview-09-2026';

function status(texto, tipo) {
    const el = $('status');
    el.textContent = texto;
    el.className = 'status' + (tipo ? ' ' + tipo : '');
}

function resultado(id, texto, tipo) {
    const el = $(id);
    el.textContent = texto;
    el.className = 'resultado-teste' + (tipo ? ' ' + tipo : '');
}

const limpar = (v) => String(v || '').trim();

// -------------------------------------------------------------
// Permissões de site (host_permissions). O Chrome concede na instalação;
// o Firefox (Manifest V3) não: é preciso pedir ao usuário, num clique.
// -------------------------------------------------------------
const ORIGENS = (api.runtime.getManifest().host_permissions || []);

async function verificarPermissoes() {
    if (!api.permissions) return true;
    try {
        const faltando = [];
        for (const o of ORIGENS) if (!(await api.permissions.contains({ origins: [o] }))) faltando.push(o);
        $('aviso-permissoes').hidden = !faltando.length;
        $('origens-faltando').textContent = faltando.map((o) => o.replace(/^https:\/\/|\/\*$/g, '')).join(', ');
        return !faltando.length;
    } catch (e) { return true; }
}

// Precisa ser chamada direto no clique (o navegador só mostra o pedido após um gesto do usuário).
function pedirPermissoes() {
    if (!api.permissions) return Promise.resolve(true);
    try {
        return Promise.resolve(api.permissions.request({ origins: ORIGENS }))
            .catch(() => false)
            .then((ok) => { verificarPermissoes(); return ok; });
    } catch (e) { return Promise.resolve(false); }
}
const modeloValido = (m) => /^[a-z0-9][a-z0-9.\-]{1,80}$/i.test(m);

function lerCampos() {
    return {
        safeBrowsingKey: limpar($('sb-chave').value),
        geminiKey: limpar($('gemini-chave').value),
        abuseipdbKey: limpar($('abuse-chave').value),
        geminiModelo: limpar($('gemini-modelo').value).replace(/^models\//, ''),
        usarAgente: $('agente-usar').checked,
        agenteId: limpar($('agente-id').value),
        agenteModelo: limpar($('agente-modelo').value).replace(/^models\//, '')
    };
}

async function carregar() {
    try {
        const r = await api.storage.local.get(CHAVE_CONFIG);
        const c = r[CHAVE_CONFIG] || {};
        $('sb-chave').value = c.safeBrowsingKey || '';
        $('gemini-chave').value = c.geminiKey || '';
        $('abuse-chave').value = c.abuseipdbKey || '';
        $('gemini-modelo').value = c.geminiModelo || MODELO_PADRAO;
        $('agente-usar').checked = typeof c.usarAgente === 'boolean' ? c.usarAgente : !!(typeof CONFIG !== 'undefined' && CONFIG.USAR_AGENTE);
        $('agente-id').value = c.agenteId || AGENTE_PADRAO;
        $('agente-modelo').value = c.agenteModelo || '';
        if (!c.safeBrowsingKey || !c.geminiKey) {
            status('Preencha as chaves que faltam e clique em Salvar. Sem chave, o módulo correspondente fica sem consulta.', 'aviso');
        }
    } catch (e) {
        status('Não foi possível ler as configurações: ' + e.message, 'erro');
    }
}

async function salvar() {
    pedirPermissoes(); // no clique de Salvar, antes de qualquer await
    const c = lerCampos();
    if (!c.geminiModelo) c.geminiModelo = MODELO_PADRAO;
    if (!modeloValido(c.geminiModelo)) {
        status('Nome de modelo inválido. Use só letras, números, ponto e hífen (ex.: gemini-3.5-flash-lite).', 'erro');
        return;
    }
    if (!c.agenteId) c.agenteId = AGENTE_PADRAO;
    if (!modeloValido(c.agenteId) || (c.agenteModelo && !modeloValido(c.agenteModelo))) {
        status('Nome de agente ou de modelo do agente inválido. Use só letras, números, ponto e hífen.', 'erro');
        return;
    }
    try {
        await api.storage.local.set({ [CHAVE_CONFIG]: c });
        $('gemini-modelo').value = c.geminiModelo;
        const faltam = [!c.safeBrowsingKey && 'Safe Browsing', !c.geminiKey && 'Gemini'].filter(Boolean);
        status(faltam.length
            ? `✅ Salvo. Ainda sem chave: ${faltam.join(' e ')}.`
            : '✅ Salvo. Os painéis abertos já usam as novas configurações.', faltam.length ? 'aviso' : 'ok');
    } catch (e) {
        status('Falha ao salvar: ' + e.message, 'erro');
    }
}

async function remover() {
    if (!confirm('Remover as chaves salvas neste navegador?')) return;
    try {
        await api.storage.local.remove(CHAVE_CONFIG);
        $('sb-chave').value = '';
        $('gemini-chave').value = '';
        $('abuse-chave').value = '';
        $('gemini-modelo').value = MODELO_PADRAO;
        $('agente-usar').checked = false;
        $('agente-id').value = AGENTE_PADRAO;
        $('agente-modelo').value = '';
        resultado('sb-resultado', '');
        resultado('gemini-resultado', '');
        resultado('abuse-resultado', '');
        status('Chaves removidas.', 'ok');
    } catch (e) {
        status('Falha ao remover: ' + e.message, 'erro');
    }
}

async function requisitar(url, opcoes) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 15000);
    try {
        const resp = await fetch(url, { ...opcoes, signal: ctrl.signal });
        let corpo = null;
        try { corpo = await resp.json(); } catch (e) { /* sem JSON */ }
        return { ok: resp.ok, status: resp.status, corpo };
    } catch (e) {
        return { ok: false, status: 0, corpo: null, erro: e.name === 'AbortError' ? 'tempo esgotado' : e.message };
    } finally {
        clearTimeout(t);
    }
}

function descreverFalha(r) {
    if (r.status === 0) return `sem resposta (${r.erro || 'falha de rede'})`;
    const msg = r.corpo && r.corpo.error && r.corpo.error.message;
    return `HTTP ${r.status}${msg ? ': ' + msg : ''}`;
}

async function testarSafeBrowsing() {
    const chave = limpar($('sb-chave').value);
    if (!chave) { resultado('sb-resultado', 'Informe a chave antes de testar.', 'erro'); return; }
    const btn = $('sb-testar');
    btn.disabled = true;
    resultado('sb-resultado', 'Testando...');
    const r = await requisitar(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(chave)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            client: { clientId: 'soc-threat-analyzer', clientVersion: '2.0.0' },
            threatInfo: {
                threatTypes: ['MALWARE'], platformTypes: ['ANY_PLATFORM'],
                threatEntryTypes: ['URL'], threatEntries: [{ url: 'https://example.com/' }]
            }
        })
    });
    resultado('sb-resultado', r.ok ? '✅ Chave aceita pelo Safe Browsing.' : '❌ ' + descreverFalha(r), r.ok ? 'ok' : 'erro');
    btn.disabled = false;
}

async function testarAbuseIpdb() {
    const chave = limpar($('abuse-chave').value);
    if (!chave) { resultado('abuse-resultado', 'Informe a chave antes de testar.', 'erro'); return; }
    // Pede a permissão de acesso ao AbuseIPDB antes do primeiro await (ainda dentro do clique).
    if (!(await pedirPermissoes())) {
        resultado('abuse-resultado', '❌ Sem permissão para acessar api.abuseipdb.com. Clique em "Conceder permissões" no topo da página.', 'erro');
        return;
    }
    const btn = $('abuse-testar');
    btn.disabled = true;
    resultado('abuse-resultado', 'Testando...');
    // Consulta um IP público conhecido (gasta 1 das consultas diárias).
    const r = await requisitar('https://api.abuseipdb.com/api/v2/check?ipAddress=1.1.1.1&maxAgeInDays=30', {
        headers: { Key: chave, Accept: 'application/json' }
    });
    const msg = r.corpo && r.corpo.errors && r.corpo.errors[0] && r.corpo.errors[0].detail;
    if (r.status === 0 && /NetworkError|Failed to fetch/i.test(r.erro || '')) r.erro += '; verifique as permissões da extensão e se algum bloqueador de anúncios está barrando o site';
    resultado('abuse-resultado', r.ok ? '✅ Chave aceita pelo AbuseIPDB.'
        : '❌ ' + (r.status === 0 ? `sem resposta (${r.erro || 'falha de rede'})` : `HTTP ${r.status}${msg ? ': ' + msg : ''}`), r.ok ? 'ok' : 'erro');
    btn.disabled = false;
}

async function testarGemini() {
    const chave = limpar($('gemini-chave').value);
    const modelo = limpar($('gemini-modelo').value).replace(/^models\//, '');
    if (!chave) { resultado('gemini-resultado', 'Informe a chave antes de testar.', 'erro'); return; }
    const btn = $('gemini-testar');
    btn.disabled = true;
    resultado('gemini-resultado', 'Testando...');

    const r = await requisitar('https://generativelanguage.googleapis.com/v1beta/models?pageSize=200', {
        headers: { 'x-goog-api-key': chave }
    });
    if (!r.ok) {
        resultado('gemini-resultado', '❌ ' + descreverFalha(r), 'erro');
        btn.disabled = false;
        return;
    }
    const nomes = ((r.corpo && r.corpo.models) || [])
        .filter((m) => (m.supportedGenerationMethods || []).includes('generateContent'))
        .map((m) => String(m.name || '').replace(/^models\//, ''))
        .filter(Boolean)
        .sort();
    const lista = $('lista-modelos');
    lista.replaceChildren(...nomes.map((n) => { const o = document.createElement('option'); o.value = n; return o; }));

    if (!modelo) {
        resultado('gemini-resultado', `✅ Chave aceita. ${nomes.length} modelos disponíveis (veja as sugestões no campo).`, 'ok');
    } else if (nomes.includes(modelo)) {
        resultado('gemini-resultado', `✅ Chave aceita e o modelo "${modelo}" está disponível.`, 'ok');
    } else {
        resultado('gemini-resultado', `⚠️ Chave aceita, mas o modelo "${modelo}" não aparece na lista desta chave. Escolha um nas sugestões do campo.`, 'erro');
    }
    btn.disabled = false;
}

document.addEventListener('DOMContentLoaded', () => {
    carregar();
    verificarPermissoes();
    $('btn-permissoes').addEventListener('click', () => { pedirPermissoes(); });
    $('btn-salvar').addEventListener('click', salvar);
    $('btn-remover').addEventListener('click', remover);
    $('sb-testar').addEventListener('click', testarSafeBrowsing);
    $('gemini-testar').addEventListener('click', testarGemini);
    $('abuse-testar').addEventListener('click', testarAbuseIpdb);
    document.querySelectorAll('button.mostrar').forEach((b) => {
        b.addEventListener('click', () => {
            const campo = $(b.dataset.alvo);
            const mostrar = campo.type === 'password';
            campo.type = mostrar ? 'text' : 'password';
            b.textContent = mostrar ? '🙈 Ocultar' : '👁 Mostrar';
        });
    });
    // Enter em qualquer campo salva.
    document.querySelectorAll('input').forEach((i) => i.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') salvar(); }));
});
