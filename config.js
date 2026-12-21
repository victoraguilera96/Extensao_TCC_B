// Configuração padrão da extensão.
// As chaves de API NÃO ficam mais no código: são informadas na página de Opções
// (clique direito no ícone > Opções, ou o botão ⚙️ no painel) e guardadas no
// armazenamento local do navegador. Os valores abaixo só valem se as Opções estiverem vazias.
const CONFIG = {
  SAFE_BROWSING_KEY: '',
  GEMINI_API_KEY: '',
  ABUSEIPDB_KEY: '',
  GEMINI_MODELO: 'gemini-3.5-flash-lite',

  // Modo agente (Google Managed Agents / Interactions API): o Gemini usa os módulos
  // de análise como ferramentas e decide o que consultar antes de escrever o parecer.
  USAR_AGENTE: false,
  AGENTE_ID: 'antigravity-preview-09-2026',
  AGENTE_MODELO: '', // vazio = modelo padrão do agente

  // Certificado: obtido do crt.sh (Certificate Transparency), sem chave.
  // Idade do domínio: RDAP via rdap.org (sem chave).

  // Base de teste (somente leitura, via GitHub).
  PHISHING_POT: { dono: 'rf-peixoto', repo: 'phishing_pot', ramo: 'main', pasta: 'email' }
};
