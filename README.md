# Extensão Para Navegador para a Detecção de Phishing 

Extensão de navegador que analisa e-mails abertos no **Gmail** e no **Outlook** em busca de indícios de phishing. Ela extrai URLs, cabeçalhos de autenticação, IP de origem e anexos da mensagem, consulta serviços externos e calcula um **escore de risco de 0 a 100**, acompanhado de um parecer em linguagem natural gerado pelo Google gemini-3.5-flash-lite.

> ⚠️ Ferramenta acadêmica de apoio à análise. Um escore baixo **não garante** que a mensagem seja legítima.

---

## Funcionalidades

- **Painel lateral no webmail**: clique no ícone da extensão com um e-mail aberto no Gmail ou Outlook e o painel é aberto ao lado da mensagem, já com os dados extraídos.
- **Janela independente**: em qualquer outra página, o ícone abre o painel numa janela própria (útil para a base de teste).
- **Módulos de análise**
  | Módulo | O que verifica | Serviço |
  |---|---|---|
  | URLs | Reputação dos links e sinais locais (IP no lugar do domínio, credenciais na URL, encurtadores, excesso de subdomínios) | Análise local |
  | Safe Browsing | Se as URLs constam nas listas de ameaças do Google | Google Safe Browsing |
  | Certificado | Validade, emissor e idade do primeiro certificado do domínio | crt.sh (Certificate Transparency) |
  | Autenticação | Resultados de SPF, DKIM e DMARC nos cabeçalhos, alinhamento do Return-Path e Reply-To divergente | Cabeçalhos da mensagem + Cloudflare DoH |
  | IP | Geolocalização, ASN e provedor do servidor de origem | ipwho.is |
  | Anexos | Extensões de risco e extensões duplas (ex.: `fatura.pdf.exe`) | Análise local |
- **Escore de risco ponderado** (0–100) com detalhamento por módulo.
- **Parecer da IA** (Google Gemini) com veredito, evidências, pontos de atenção, recomendações e limitações. Se a IA estiver indisponível, um relatório local é gerado no lugar.
- **Modo agente (opcional)**: com o Google Managed Agents (Interactions API, agente `antigravity-preview-09-2026`), o Gemini recebe os módulos de análise como ferramentas (*function calling*) e decide sozinho o que consultar, por exemplo o certificado e a idade do domínio de um link suspeito ou a reputação do IP de origem. A extensão executa cada consulta no próprio navegador e devolve o resultado ao agente, que escreve o parecer e lista as consultas feitas. O escore continua sendo calculado localmente. Ative em Opções > Google Gemini > Modo agente (código em `agente.js`). Se o agente falhar, o parecer simples é gerado no lugar.
- **Ablação do escore**: componentes podem ser desligados individualmente para medir a contribuição de cada um, com modo *redistribuir* ou *zerar* o peso do módulo removido.
- **Base de teste Phishing Pot**: carrega amostras `.eml` reais do repositório [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) por número, em sequência ou aleatoriamente, com opção de análise automática.
- **Exportação** do relatório em JSON ou impressão em PDF.
- Tema claro e escuro.

---

## Como o escore é calculado

Cada módulo acumula pontos até o seu máximo. A contribuição na nota final é:

```
contribuição = (pontos do módulo ÷ máximo do módulo) × peso
```

| Módulo | Peso |
|---|---:|
| URLs | 40 |
| Google Safe Browsing / Certificado | 14 |
| SPF | 12 |
| DKIM | 12 |
| DMARC | 12 |
| Anexos | 10 |
| **Total** | **100** |

Os pesos são fixos: um módulo que não pôde ser executado mantém o peso e contribui com 0.

| Faixa | Classificação |
|---|---|
| 0–29 | 🟢 Risco baixo |
| 30–69 | 🟡 Risco médio |
| 70–100 | 🔴 Risco crítico |

---

## Instalação

### 1. Clonar o repositório

```bash
git clone https://github.com/SEU-USUARIO/tcc-b.git
cd tcc-b
```

### 2. Configurar as chaves

Crie o arquivo `config.js` na raiz:

```js
const CONFIG = {
  SAFE_BROWSING_KEY: 'SUA_CHAVE_SAFE_BROWSING',
  GEMINI_API_KEY: 'SUA_CHAVE_GEMINI',
  GEMINI_MODELO: 'gemini-3.5-flash-lite',

  // Opcional. A API v4 do SSL Labs exige um e-mail registrado.
  // Se ficar vazio, os dados do certificado vêm do crt.sh.
  SSLLABS_EMAIL: '',

  PHISHING_POT: { dono: 'rf-peixoto', repo: 'phishing_pot', ramo: 'main', pasta: 'email' }
};
```

Onde obter as chaves:

- **Google Safe Browsing**: ative a *Safe Browsing API* no [Google Cloud Console](https://console.cloud.google.com/) e gere uma chave de API.
- **Google Gemini**: gere uma chave no [Google AI Studio](https://aistudio.google.com/).
- **SSL Labs** (opcional): registre um e-mail conforme a [documentação da API v4](https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md).

### 3. Carregar no navegador

**Firefox**
1. Acesse `about:debugging#/runtime/this-firefox`.
2. Clique em **Carregar extensão temporária…** e selecione o `manifest.json`.

**Chrome / Edge / Brave**
1. Acesse `chrome://extensions`.
2. Ative o **Modo do desenvolvedor**.
3. Clique em **Carregar sem compactação** e selecione a pasta do projeto.

---

## Uso

1. Abra um e-mail no Gmail ou no Outlook.
2. Clique no ícone da extensão para abrir o painel lateral.
3. Clique em **⚡ Executar Análise Completa em 1 Clique**, ou execute os módulos um a um.
4. Veja o escore e clique em **Mostrar mais** para ler o parecer da IA.
5. Exporte o resultado em JSON ou PDF, se quiser.

Para testar sem um e-mail real, abra a extensão fora do webmail, clique em **Conectar à base de teste** e carregue uma amostra (ex.: `25` ou `sample-25.eml`).

---

## Estrutura do projeto

```
├── manifest.json    # Permissões, content scripts, compatibilidade Firefox
├── background.js    # Abre/fecha o painel lateral ou a janela independente
├── content.js       # Injetado no Gmail/Outlook: captura o e-mail e envia ao painel
├── parser.js        # Extrai cabeçalhos, URLs, IP, autenticação e anexos
├── window.html      # Interface do painel
├── window.js        # Módulos de análise, escore, IA, base de teste e exportação
└── config.js        # Chaves e configurações
```

---

## Webmails suportados

- `mail.google.com`
- `outlook.live.com`
- `outlook.office.com` / `outlook.office365.com`
- `*.outlook.com`

---

## Privacidade e segurança

- O conteúdo do e-mail **não é enviado**. Apenas URLs, domínios e o IP de origem são enviados aos serviços de consulta listados acima.
- O parecer da IA recebe um resumo estruturado dos resultados (assunto, remetente, domínios, URLs e veredictos), não o corpo completo da mensagem.
- Os dados enviados à IA são marcados como não confiáveis no prompt, para reduzir o risco de prompt injections vindas do próprio e-mail.
- **Não publique o `config.js`**: ele contém chaves de API pessoais.

---

## Limitações

- A ausência de alertas no Safe Browsing ou no URLScan não prova que um link é seguro.
- A extração depende da estrutura das páginas do Gmail e do Outlook, que pode mudar sem aviso.
- Serviços gratuitos (URLScan, crt.sh, ipwho.is) têm limites de requisição e podem ficar indisponíveis.

---

## Créditos

- Amostras de teste: [Phishing Pot](https://github.com/rf-peixoto/phishing_pot), de rf-peixoto.
- Autor: Victor G. V. F. Aguilera — CTISM/UFSM.

## Licença

Defina a licença do projeto (ex.: MIT) e adicione o arquivo `LICENSE`.
