# Extensão de Navegador para a Detecção de Phishing (TCC B)

Extensão de navegador que analisa e-mails abertos no **Gmail** e no **Outlook** em busca de indícios de phishing. Ela extrai URLs, cabeçalhos de autenticação, IP de origem, consulta serviços externos (APIs) e calcula um **escore de risco de 0 a 100**, acompanhado de um parecer em linguagem natural gerado pelo **Google Gemini** (padrão: `gemini-3.5-flash-lite`).

> ⚠️ Ferramenta acadêmica de apoio à análise. Um escore baixo **não garante** que a mensagem seja legítima.

---

## Funcionalidades

### Interface
- **Painel lateral no webmail**: com um e-mail aberto no Gmail ou no Outlook, clique no ícone da extensão e o painel abre ao lado da mensagem, já com os dados extraídos.
- **Largura ajustável**: arraste a borda esquerda do painel (ou use as setas do teclado nela) para deixá-lo entre 360 e 1100 px. A largura escolhida fica salva.
- **Janela independente**: em qualquer outra página, o ícone abre o painel numa janela própria, útil para a base de teste e para arquivos `.eml`.
- **Nota no ícone**: depois da análise, o ícone mostra a nota (ex.: `70`) na cor da faixa de risco.
- **Aviso de conclusão**: se o quadro do escore estiver fora da tela quando a análise terminar, um aviso aparece com a nota.
- Tema claro e escuro, ajuste do tamanho do texto e ajuda embutida (❔) com o passo a passo para Gmail e Outlook.

### Módulos de análise

| Módulo | O que verifica | Serviço |
|---|---|---|
| Links do e-mail | Sinais locais em cada URL (IP no lugar do domínio, credenciais na URL, porta incomum, HTTP sem TLS, punycode, excesso de subdomínios, encurtadores, links de download, código embutido) e histórico de varreduras | Análise local |
| Safe Browsing | Se as URLs constam nas listas de ameaças do Google | Google Safe Browsing |
| Certificado | Validade, emissor e idade do primeiro certificado do domínio | crt.sh (Certificate Transparency) |
| Idade do domínio | Data de registro e registrador do domínio (domínios de phishing costumam ser recentes) | RDAP (rdap.org) |
| Autenticação | SPF, DKIM e DMARC nos cabeçalhos e nos registros DNS, alinhamento do Return-Path e Reply-To divergente | Cabeçalhos da mensagem|
| Caminho do e-mail | Servidores por onde a mensagem passou (cabeçalhos `Received`) e o tempo entre cada salto | Análise local |
| Geolocalização e reputação do IP | País, ASN e provedor do servidor de origem; denúncias de abuso do IP | ipwho.is + AbuseIPDB (opcional) |
| Anexos | Nome e tipo dos anexos | Análise local |

### Escore, IA e relatório
- **Escore de risco ponderado** (0 a 100) com o detalhamento de cada módulo e o motivo de cada ponto.
- **Parecer da IA** (Google Gemini) com, 5 seções: veredito, evidências, pontos de atenção, recomendações e limitações. Se a IA estiver indisponível, um relatório local é gerado no lugar.
- **Modo agente (opcional)**: com o Google Managed Agents (Interactions API, agente `antigravity-preview-09-2026`), o Gemini recebe os módulos de análise como ferramentas (*function calling*) e decide sozinho o que consultar, por exemplo o certificado e a idade do domínio de um link suspeito ou a reputação do IP de origem. A extensão executa cada consulta no próprio navegador e devolve o resultado ao agente, que escreve o parecer e lista as consultas feitas. O escore continua sendo calculado localmente. Se o agente falhar, o parecer simples do Gemini é gerado no lugar e, se este também falhar, o relatório local. Código em `agente.js`.
- **Ablação do escore**: cada componente do escore pode ser desligado individualmente para medir a sua contribuição, com o modo *redistribuir* (o peso do módulo removido vai para os demais) ou *zerar* (o peso é mantido e a contribuição é 0).
- **Exportação** do relatório em JSON ou impressão em PDF.

### Base de teste
- **Phishing Pot**: carrega amostras `.eml` reais do repositório [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) por número (ex.: `25` ou `sample-25.eml`), em sequência (◀ ▶) ou aleatoriamente.
- **Arquivo local**: abra um `.eml` do computador pelo botão ou arrastando o arquivo para o quadro da base de teste.

---

## Como o escore é calculado

Cada módulo acumula pontos até o seu máximo. A contribuição na nota final é:

```
contribuição = (pontos do módulo ÷ máximo do módulo) × peso
```

| Módulo | Peso | O que pontua |
|---|---:|---|
| URLs | 40 | Certificado expirado (20) e encurtador de link (20) |
| Google Safe Browsing | 14 | URL listada como ameaça |
| SPF | 12 | Qualquer resultado diferente de `pass` (softfail, fail, neutral, none, erro ou ausente) |
| DKIM | 12 | Mensagem sem assinatura ou assinatura que falhou |
| DMARC | 12 | Falha na mensagem (com p=none, quarantine ou reject) ou domínio sem política |
| Anexos | 10 | Anexo `.pdf` (5) e anexo `.html`/`.htm` (5) |
| **Total** | **100** | |

Quando só um componente de URLs ou de Anexos está ativo na ablação, ele vale o máximo inteiro do módulo. Um módulo que não pôde ser executado mantém o peso e contribui com 0; os demais não são reescalonados.

Os módulos de idade do domínio, caminho do e-mail e reputação do IP não entram no escore: eles aparecem no painel e são enviados à IA como contexto.

| Faixa | Classificação |
|---|---|
| 0–29 | 🟢 Risco baixo |
| 30–69 | 🟡 Risco médio |
| 70–100 | 🔴 Risco crítico |

---

## Instalação

### 1. Obter o código

Clone o repositório ou extraia o arquivo `extensao-tcc-b.zip` numa pasta.

```bash
git clone https://github.com/SEU-USUARIO/tcc-b.git
cd tcc-b
```

### 2. Carregar no navegador

**Chrome / Edge / Brave**
1. Acesse `chrome://extensions`.
2. Ative o **Modo do desenvolvedor**.
3. Clique em **Carregar sem compactação** e selecione a pasta do projeto.

**Firefox**
1. Acesse `about:debugging#/runtime/this-firefox`.
2. Clique em **Carregar extensão temporária…** e selecione o `manifest.json`.
3. Se a página de Opções mostrar o aviso **Permissões de acesso**, clique em **Conceder permissões**; sem isso as consultas externas falham com `NetworkError`.

### 3. Informar as chaves nas Opções

As chaves **não ficam mais no código**. Abra as Opções (botão ⚙️ no painel ou clique direito no ícone > **Opções**), preencha as chaves, use os botões **Testar** e clique em **Salvar**. Elas são guardadas no armazenamento local do navegador e podem ser apagadas em **Remover chaves salvas**.

| Opção | Para que serve | Onde obter |
|---|---|---|
| Google Safe Browsing | Módulo Safe Browsing | Ative a *Safe Browsing API* no [Google Cloud Console](https://console.cloud.google.com/) e gere uma chave |
| Google Gemini | Parecer da IA e modo agente | [Google AI Studio](https://aistudio.google.com/) |
| Modelo | Modelo do Gemini (o botão **Testar e listar modelos** mostra os disponíveis) | Padrão: `gemini-3.5-flash-lite` |
| Modo agente | Liga o Google Managed Agents; permite trocar o agente e o modelo dele | Usa a mesma chave do Gemini |
| AbuseIPDB (opcional) | Reputação do IP de origem | Conta gratuita em [abuseipdb.com](https://www.abuseipdb.com/) |

O arquivo `config.js` guarda só os valores padrão, usados quando as Opções estão vazias.

---

## Uso

1. Abra um e-mail no Gmail ou no Outlook.
2. Clique no ícone da extensão para abrir o painel lateral.
3. Clique em **⚡ Executar Análise Completa em 1 Clique**, ou execute os módulos um a um.
4. Veja o escore (e os motivos em **Detalhes**) e clique em **Mostrar mais** para ler o parecer da IA.
5. Exporte o resultado em JSON ou PDF, se quiser.

Para testar sem um e-mail real, clique no ícone fora do webmail, depois em **Conectar à base de teste**, e carregue uma amostra (ex.: `25`), ou abra um arquivo `.eml` do computador.

---

## Estrutura do projeto

```
├── manifest.json    # Permissões, content scripts, compatibilidade com o Firefox
├── background.js    # Abre/fecha o painel lateral ou a janela independente; nota no ícone
├── content.js       # Injetado no Gmail/Outlook: captura o e-mail, insere o painel e ajusta a largura
├── parser.js        # Extrai cabeçalhos, URLs, IP, autenticação, rota e anexos; sinais locais das URLs
├── window.html      # Interface do painel
├── window.js        # Módulos de análise, escore, ablação, IA, base de teste e exportação
├── agente.js        # Modo agente (Google Managed Agents / Interactions API)
├── options.html     # Página de Opções (chaves de API, modelo, modo agente)
├── options.js       # Lógica das Opções: salvar, testar chaves e pedir permissões
├── config.js        # Valores padrão
├── icons/           # Ícones da extensão
└── fonts/           # Fonte Plus Jakarta Sans (licença OFL)
```

---

## Webmails suportados

- `mail.google.com`
- `outlook.live.com`
- `outlook.office.com` / `outlook.office365.com`
- `*.outlook.com`

---

## Privacidade e segurança

- O corpo do e-mail **não é enviado** aos serviços de consulta. Apenas URLs, domínios e o IP de origem são enviados aos serviços listados acima.
- O parecer da IA recebe um resumo estruturado dos resultados (assunto, remetente, domínios, URLs e veredictos), não o corpo completo da mensagem.
- Os dados enviados à IA são marcados como não confiáveis no prompt, para reduzir o risco de *prompt injection* vinda do próprio e-mail.
- As chaves de API ficam só no armazenamento local do navegador.

---

## Limitações

- A ausência de alertas no Safe Browsing ou no URLScan não prova que um link é seguro.
- A extração depende da estrutura das páginas do Gmail e do Outlook, que pode mudar sem aviso.
- Serviços gratuitos (URLScan, crt.sh, rdap.org, ipwho.is, AbuseIPDB) têm limites de requisição e podem ficar indisponíveis.
- O modo agente usa uma API em versão *preview*, que pode mudar.

---

## Créditos

- Amostras de teste: [Phishing Pot](https://github.com/rf-peixoto/phishing_pot), de rf-peixoto.
- Fonte: [Plus Jakarta Sans](https://fonts.google.com/specimen/Plus+Jakarta+Sans), licença SIL Open Font License (`fonts/OFL.txt`).
- Autor: Victor G. V. F. Aguilera, CTISM/UFSM.

## Licença

Distribuído sob a licença MIT. Veja o arquivo [`LICENSE`](LICENSE).
