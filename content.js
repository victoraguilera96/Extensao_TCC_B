// content.js: painel lateral e captura de e-mails no Gmail e no Outlook.
// A extração dos dados fica em parser.js (carregado antes deste arquivo).
(function () {
  'use strict';

  const api = typeof browser !== 'undefined' ? browser : chrome;
  const ORIGEM_EXT = new URL(api.runtime.getURL('')).origin;

  let painel = null;
  let iframe = null;
  let painelPronto = false;
  let ultimosDados = null;

  // -------------------------------------------------------------
  // Painel lateral
  // -------------------------------------------------------------
  function criarPainel() {
    if (painel) return;

    painel = document.createElement('div');
    painel.id = 'painel-soc-integrado';
    painel.style.cssText = `
      position: fixed !important;
      top: 0 !important;
      right: -430px !important;
      width: 410px !important;
      height: 100vh !important;
      background-color: #0f172a !important;
      z-index: 2147483647 !important;
      box-shadow: -5px 0 25px rgba(0,0,0,0.6) !important;
      transition: right 0.35s ease-in-out !important;
      border-left: 1px solid rgba(255,255,255,0.1) !important;
    `;

    iframe = document.createElement('iframe');
    iframe.id = 'iframe-soc-painel';
    iframe.title = 'SOC Threat Analyzer';
    iframe.src = api.runtime.getURL('window.html');
    iframe.style.cssText = 'width:100%;height:100%;border:none;background:transparent;';

    painel.appendChild(iframe);
    document.body.appendChild(painel);
  }

  const painelAberto = () => !!painel && painel.style.right === '0px';

  function abrirPainel() {
    criarPainel();
    painel.style.setProperty('right', '0px', 'important');
  }

  function fecharPainel() {
    if (painel) painel.style.setProperty('right', '-430px', 'important');
  }

  function alternarPainel() {
    criarPainel();
    if (painelAberto()) fecharPainel(); else abrirPainel();
  }

  // Os dados vão somente para o iframe da extensão (targetOrigin fixo), nunca para a página.
  function enviarDados() {
    if (!iframe || !painelPronto || !ultimosDados) return;
    iframe.contentWindow.postMessage({ acao: 'CARREGAR_DADOS_DIRETO', dados: ultimosDados }, ORIGEM_EXT);
  }

  // Só aceitamos mensagens vindas do nosso próprio iframe (origem da extensão).
  window.addEventListener('message', (ev) => {
    if (!iframe || ev.source !== iframe.contentWindow || ev.origin !== ORIGEM_EXT) return;
    const msg = ev.data || {};
    if (msg.acao === 'PAINEL_PRONTO') {
      painelPronto = true;
      enviarDados();
    } else if (msg.acao === 'FECHAR_PAINEL_LATERAL') {
      fecharPainel();
    } else if (msg.acao === 'ANALISE_CONCLUIDA') {
      // Painel fechado: avisa na própria página que a análise terminou.
      const d = msg.dados;
      if (!painelAberto() && d && typeof d.pontos === 'number' && ['low', 'medium', 'high'].includes(d.classe)) {
        mostrarToastPagina(Math.round(d.pontos), d.classe);
      }
    } else if (msg.acao === 'DEFINIR_BADGE') {
      // Repassa ao background só a nota e a classe, já validadas.
      const d = msg.dados;
      const dados = d && typeof d.pontos === 'number' && ['low', 'medium', 'high'].includes(d.classe)
        ? { pontos: d.pontos, classe: d.classe } : null;
      try {
        const p = api.runtime.sendMessage({ acao: 'DEFINIR_BADGE', dados });
        if (p && p.catch) p.catch(() => {});
      } catch (e) { /* extensão recarregada: ignora */ }
    }
  });

  // Aviso discreto na página (Shadow DOM, para o CSS do Gmail/Outlook não interferir).
  let toastHost = null;
  let timerToast = 0;
  function mostrarToastPagina(pontos, classe) {
    const cores = { low: '#10b981', medium: '#f59e0b', high: '#ef4444' };
    if (!toastHost) {
      toastHost = document.createElement('div');
      toastHost.id = 'tccb-toast-host';
      const raiz = toastHost.attachShadow({ mode: 'closed' });
      const estilo = document.createElement('style');
      estilo.textContent = `
        button { all: initial; position: fixed; right: 20px; bottom: 20px; z-index: 2147483647;
          font: 700 13px 'Segoe UI', system-ui, sans-serif; color: #f8fafc; background: #0f172a;
          border: 2px solid #06b6d4; border-radius: 22px; padding: 10px 16px; cursor: pointer;
          box-shadow: 0 8px 24px rgba(0,0,0,0.35); opacity: 0; transform: translateY(16px);
          transition: opacity .25s, transform .25s; }
        button.visivel { opacity: 1; transform: translateY(0); }
        button:focus-visible { outline: 2px solid #06b6d4; outline-offset: 2px; }`;
      const botao = document.createElement('button');
      botao.type = 'button';
      botao.addEventListener('click', () => { esconder(); abrirPainel(); });
      raiz.append(estilo, botao);
      toastHost._botao = botao;
      document.body.appendChild(toastHost);
    }
    const botao = toastHost._botao;
    const esconder = () => botao.classList.remove('visivel');
    botao.textContent = `🛡️ Análise concluída · ${pontos}/100 · abrir painel`;
    botao.style.borderColor = cores[classe];
    requestAnimationFrame(() => botao.classList.add('visivel'));
    clearTimeout(timerToast);
    timerToast = setTimeout(esconder, 6000);
  }

  // -------------------------------------------------------------
  // Captura
  // -------------------------------------------------------------
  function processarCaptura(textoBruto) {
    const dados = SOCParser.analisarEmail(textoBruto, { origem: 'pagina' });
    if (!dados.dominio && !dados.ip && dados.urls.length === 0) return false;
    ultimosDados = dados;
    criarPainel();
    abrirPainel();
    enviarDados();
    return true;
  }

  // Outlook: o texto do modal "Detalhes da mensagem / Código-fonte".
  const ehOutlook = /(^|\.)outlook\.(live|office|office365)?\.?com$/i.test(location.hostname) ||
                    location.hostname.includes('outlook');
  let ultimoHash = '';
  let timer = null;

  function hashTexto(s) {
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
    return h + ':' + s.length;
  }

  function verificarModalOutlook() {
    const modal = document.querySelector('[role="dialog"]') ||
                  document.querySelector('.ms-Dialog-main') ||
                  document.querySelector('[data-automation-id="MessageDetailsModal"]');
    if (!modal) { ultimoHash = ''; return; }

    const texto = modal.innerText || '';
    if (texto.length < 100) return;
    if (!/Received:|Authentication-Results:|Received-SPF:/.test(texto)) return;

    const h = hashTexto(texto);
    if (h === ultimoHash) return;
    ultimoHash = h;
    processarCaptura(texto);
  }

  if (ehOutlook) {
    new MutationObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(verificarModalOutlook, 500);
    }).observe(document.body, { childList: true, subtree: true });
  }

  // Gmail: página "Mostrar original" (view=om) dentro de mail.google.com.
  if (location.hostname === 'mail.google.com' && /[?&]view=om\b/.test(location.search)) {
    const capturarOriginal = () => setTimeout(() => {
      const fonte = document.querySelector('pre');
      processarCaptura((fonte && fonte.innerText) || document.body.innerText);
    }, 600);
    if (document.readyState === 'complete') capturarOriginal();
    else window.addEventListener('load', capturarOriginal);
  }

  // Clique no ícone da extensão (via background.js).
  api.runtime.onMessage.addListener((req, _remetente, responder) => {
    if (req && req.acao === 'TOGGLE_PANEL') {
      alternarPainel();
      responder({ ok: true });
    }
  });
})();
