// Clique no ícone: alterna o painel lateral no Gmail/Outlook.
// Em qualquer outra página (sem content script), abre o painel em janela própria,
// que também serve para usar a base de teste.
const api = typeof browser !== 'undefined' ? browser : chrome;
const acao = api.action || api.browserAction;

function abrirJanelaIndependente() {
  api.windows.create({
    url: api.runtime.getURL('window.html'),
    type: 'popup',
    width: 520,
    height: 800
  });
}

acao.onClicked.addListener(async (tab) => {
  let painelAlternado = false;
  if (tab && tab.id != null) {
    try {
      const resposta = await api.tabs.sendMessage(tab.id, { acao: 'TOGGLE_PANEL' });
      painelAlternado = !!(resposta && resposta.ok);
    } catch (e) {
      // Aba sem content script (não é Gmail/Outlook).
    }
  }
  if (!painelAlternado) abrirJanelaIndependente();
});

// Badge no ícone com a nota da última análise (ex.: "70" em vermelho).
// Pedido vem do painel: pelo content script (aba do Gmail/Outlook, badge só daquela aba)
// ou direto da janela independente (badge global, pois a janela não tem ícone próprio).
const CORES_BADGE = { low: '#10b981', medium: '#f59e0b', high: '#ef4444' };
const NIVEL_BADGE = { low: 'risco baixo', medium: 'risco médio', high: 'risco crítico' };
const semErro = (p) => { if (p && typeof p.catch === 'function') p.catch(() => {}); };

api.runtime.onMessage.addListener((msg, remetente) => {
  if (!msg || msg.acao !== 'DEFINIR_BADGE' || remetente.id !== api.runtime.id) return;
  const tabId = remetente.tab && remetente.tab.id;
  const alvo = (msg.global || tabId == null) ? {} : { tabId };
  const d = msg.dados;

  if (!d || typeof d.pontos !== 'number' || !isFinite(d.pontos)) {
    semErro(acao.setBadgeText({ ...alvo, text: '' }));
    semErro(acao.setTitle({ ...alvo, title: 'Abrir Analisador de Segurança' }));
    return;
  }
  const pontos = Math.max(0, Math.min(100, Math.round(d.pontos)));
  const classe = CORES_BADGE[d.classe] ? d.classe : null;
  semErro(acao.setBadgeText({ ...alvo, text: String(pontos) }));
  semErro(acao.setBadgeBackgroundColor({ ...alvo, color: classe ? CORES_BADGE[classe] : '#64748b' }));
  if (acao.setBadgeTextColor) semErro(acao.setBadgeTextColor({ ...alvo, color: '#ffffff' }));
  semErro(acao.setTitle({ ...alvo, title: `TCC B · ameaça ${pontos}/100${classe ? ' (' + NIVEL_BADGE[classe] + ')' : ''}` }));
});
