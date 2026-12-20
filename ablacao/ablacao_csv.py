#!/usr/bin/env python3
"""
ablacao_csv.py
--------------
Ablação do score da extensão TCC B a partir dos CSVs já coletados (sem consultar nenhuma API).

Usa os pesos e máximos da Tabela 1 do artigo e as mesmas regras de pontuação da extensão.
Gera um relatório HTML (modo claro/escuro, aba para mudar os pesos com recálculo na hora)
e tabelas CSV/LaTeX. Só biblioteca padrão do Python 3.9+.

Uso (fish):
    python3 ablacao_csv.py --pasta-csv ~/Downloads/csvs
    python3 ablacao_csv.py --pasta-csv ~/Downloads/csvs --saida ablacao_818 --max-urls 0

    Os 4 CSVs são achados pelo nome dentro de --pasta-csv (ou informe cada um):
      --encurtadores   *encurtadores*.csv         (define as 818 amostras)
      --gsb            *_gsb.csv                  (URLs + certificados + Safe Browsing)
      --autenticacao   *autenticacao*.csv         (SPF/DKIM/DMARC; pode ser o de TODAS)
      --anexos         *anexos*.csv               (pode ser o de TODAS)
    Os arquivos "TODAS" são filtrados para as amostras do CSV de encurtadores.

    Opcional: --pasta-eml <pasta dos .eml> lê Reply-To, Return-Path e seletor DKIM dos próprios e-mails e
    consulta o DNS (Cloudflare DoH) para o registro SPF (+all), a chave DKIM e o registro DMARC.
    As respostas ficam em <saida>/cache_dns.json: rodar de novo só consulta o que falta (Ctrl+C salva).
      python3 ablacao_csv.py --pasta-csv . --pasta-eml ~/Downloads/.../amostras_eml --saida resultado_ablacao

Como cada CSV vira pontos (mesmas regras da extensão; máximos e pesos da Tabela 1):
    URLs (máx. 35, peso 35%)
      sinais locais   IP 5 · punycode 4 · credenciais na URL 3 · 5+ subdomínios 1   (com encurtador, até 15)
      encurtadores    2 se o e-mail usa encurtador da lista da extensão (tem_encurtador_lista_extensao)
      certificados    8 se o certificado mais recente do host da 1ª URL já tinha vencido na data da consulta;
                      4 se o primeiro certificado do domínio tinha menos de 30 dias
    Google Safe Browsing (máx. 40, peso 35%)   40 se alguma URL do e-mail estava listada
    SPF (máx. 40, peso 5%)    fail/permerror 30 · softfail 20 · none 15 · neutral 10 · temperror 5
                              + 12 se o Return-Path é de outro domínio organizacional que o From
                              + 5 registro "+all" ou duplicado · 20 sem resultado e sem registro SPF   [DNS]
    DKIM (máx. 20, peso 5%)   fail 15 · sem assinatura (none/ausente) 10 · + 8 chave pública ausente     [DNS]
    DMARC (máx. 6, peso 5%)   fail 30 · domínio sem DMARC 20 · política p=none 13
                              + 10 Reply-To de outro domínio organizacional                             [.eml]
    Resultado "pass" (DMARC: pass ou bestguesspass) deixa o módulo em 0: nenhuma regra extra conta.
    Com --apenas-falha, só fail/softfail/permerror (SPF), fail (DKIM) e fail (DMARC) pontuam.
    Domínio do remetente: o do From; se o From não tiver domínio válido, o do Return-Path (como a extensão).
    Sem domínio válido em nenhum dos dois: SPF +20, DKIM +10 (se a assinatura "passou"), DMARC +20
    ("remetente não autenticável"). Regra desta análise; --nao-pontuar-sem-dominio volta ao comportamento da extensão.
    Anexos (máx. 20, peso 20%)  PDF/HTML/executável/compactado 15 · +5 se 2+ anexos de risco ou tipo disfarçado
    Quando a soma passa do máximo do módulo, ele satura no máximo.

Quando um módulo "não roda" (como na extensão, o peso vai para os demais):
    URLs e Safe Browsing: e-mail sem nenhuma URL.   SPF/DKIM/DMARC: domínio do remetente ilegível.
    Score "sem score": nenhum módulo além de Anexos rodou.

Diferenças em relação à extensão (vão listadas no relatório):
    - não há dados do URLScan nos CSVs: esse componente fica fora da ablação;
    - sem --pasta-eml: "chave DKIM ausente no DNS", "+all" no SPF e Reply-To não entram;
    - URLs consideradas: as 5 primeiras de cada e-mail, como a extensão (mude com --max-urls; 0 = todas).

Saídas (pasta --saida, padrão "ablacao_csv"):
    relatorio.html          abra no navegador: estatísticas + aba "Pesos dos módulos" + modo escuro
    tabela_ablacao.csv/.tex uma linha por módulo removido: taxa de detecção e diferença para a referência
    scores_por_email.csv    score de cada e-mail em cada configuração, com os pontos de cada módulo
    indicadores_por_amostra.csv  uma linha por amostra com os indicadores da Tabela 1 (certificado, encurtador,
                            GSB, SPF, DKIM, DMARC, .pdf, html), pontos de cada módulo, score e classe
"""

import argparse
import csv
import json
import math
import os
import re
import statistics
import sys
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

csv.field_size_limit(10 ** 8)

# ==========================================================================
# Pesos e máximos (Tabela 1)
# ==========================================================================
MODULOS = [
    {'id': 'urls',   'nome': 'URLs',                 'max': 35, 'peso': 35},
    {'id': 'sb',     'nome': 'Google Safe Browsing', 'max': 40, 'peso': 35},
    {'id': 'spf',    'nome': 'SPF',                  'max': 40, 'peso': 5},
    {'id': 'dkim',   'nome': 'DKIM',                 'max': 20, 'peso': 5},
    {'id': 'dmarc',  'nome': 'DMARC',                'max': 6,  'peso': 5},
    {'id': 'anexos', 'nome': 'Anexos',               'max': 20, 'peso': 20},
]
# componente -> módulo (as caixas de seleção da extensão, sem o URLScan, que não está nos CSVs)
COMPONENTES = [('sinais', 'urls'), ('encurtador', 'urls'), ('certificado', 'urls'), ('safebrowsing', 'sb'),
               ('spf', 'spf'), ('spf_dns', 'spf'), ('dkim', 'dkim'), ('dkim_dns', 'dkim'),
               ('dmarc', 'dmarc'), ('replyto', 'dmarc'), ('anexos', 'anexos')]
MOD_DE = dict(COMPONENTES)
PESOS_SINAL_URL = {'ip': 5, 'punycode': 4, 'credenciais': 3, 'encurtador': 2, 'subdominios': 1}

# Linhas da tabela da ablação (ordem da Tabela 1). sub=True: tira só uma ferramenta de dentro de URLs.
LINHAS_TABELA = [
    ('Sem URLs', ['sinais', 'encurtador', 'certificado'], False),
    ('sinais locais das URLs', ['sinais'], True),
    ('encurtadores', ['encurtador'], True),
    ('certificados', ['certificado'], True),
    ('Sem Google Safe Browsing', ['safebrowsing'], False),
    ('Sem SPF', ['spf', 'spf_dns'], False),
    ('registro SPF no DNS (+all, duplicado, ausente)', ['spf_dns'], True),
    ('Sem DKIM', ['dkim', 'dkim_dns'], False),
    ('chave DKIM no DNS', ['dkim_dns'], True),
    ('Sem DMARC', ['dmarc', 'replyto'], False),
    ('Reply-To divergente', ['replyto'], True),
    ('Sem Anexos', ['anexos'], False),
]

EXT_RISCO_ANEXO = {'pdf', 'html', 'htm', 'shtml', 'xhtml', 'zip', 'rar', '7z', 'gz', 'tar', 'iso', 'img', 'exe',
                   'scr', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'bat', 'cmd', 'com', 'pif', 'lnk', 'msi', 'jar',
                   'hta', 'svg', 'docm', 'xlsm', 'pptm', 'dotm', 'xlam', 'one', 'chm'}
SUFIXOS_2NIVEIS = {
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
    'com.au', 'net.au', 'org.au', 'co.jp', 'co.nz', 'co.za', 'com.ar', 'com.mx', 'com.co',
    'com.pt', 'com.cn', 'com.tr', 'co.in', 'com.sg', 'com.hk', 'com.tw', 'co.kr', 'com.ua',
    'com.pe', 'com.ve', 'com.uy', 'com.ec'
}


# ==========================================================================
# Utilidades (mesma lógica do parser.js)
# ==========================================================================
def dominio_valido(d):
    return re.fullmatch(r'(?=.{4,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}', d or '') is not None


def dominio_organizacional(d):
    p = [x for x in re.sub(r'\.$', '', str(d or '').lower()).split('.') if x]
    if len(p) <= 2:
        return '.'.join(p)
    return '.'.join(p[-3:]) if '.'.join(p[-2:]) in SUFIXOS_2NIVEIS else '.'.join(p[-2:])


def host_da_url(u):
    try:
        p = urllib.parse.urlsplit(u)
        h = p.hostname
    except ValueError:
        return None
    if not h:
        return None
    if '[' in p.netloc:
        return '[' + h + ']'
    try:
        h.encode('ascii')
    except UnicodeEncodeError:
        try:
            h = h.encode('idna').decode('ascii')
        except UnicodeError:
            return None
    return h.lower()


def sinais_url(u):
    """sinaisUrl() do parser.js, sem o encurtador (que vem do CSV de encurtadores)."""
    h = host_da_url(u)
    if not h:
        return {}
    p = urllib.parse.urlsplit(u)
    s = {}
    if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', h) or re.fullmatch(r'\[[0-9a-f:]+\]', h, re.I) or re.fullmatch(r'0x[0-9a-f]+', h, re.I):
        s['ip'] = 'host é um endereço IP'
    if any(x.startswith('xn--') for x in h.split('.')):
        s['punycode'] = 'domínio com punycode (possível homógrafo)'
    if p.username or p.password:
        s['credenciais'] = 'credenciais embutidas na URL'
    if len(h.split('.')) >= 5:
        s['subdominios'] = 'excesso de subdomínios'
    return s


def nome_amostra(a):
    return os.path.basename(str(a).strip().replace('\\', '/'))


def num_amostra(a):
    m = re.search(r'(\d+)', nome_amostra(a))
    return int(m.group(1)) if m else 10 ** 9


def ler_csv(caminho):
    texto = Path(caminho).read_text(encoding='utf-8-sig', errors='replace')
    primeira = texto.split('\n', 1)[0]
    delim = max([';', ',', '\t'], key=primeira.count)
    return list(csv.DictReader(texto.splitlines(), delimiter=delim))


def sim(v):
    return str(v).strip().lower() in ('sim', 'true', '1', 'yes', 's')


def achar(pasta, padroes, rotulo):
    if not pasta:
        sys.exit(f'Informe --pasta-csv ou o caminho do CSV de {rotulo}.')
    for pad in padroes:
        achados = sorted(Path(pasta).expanduser().glob(pad))
        if achados:
            return achados[0]
    sys.exit(f'Não achei o CSV de {rotulo} em {pasta} (procurei {", ".join(padroes)}). Informe o caminho.')


# ==========================================================================
# Cabeçalhos dos .eml (From, Return-Path, Reply-To, seletor DKIM) e DNS
# ==========================================================================
import email
import email.header
import email.policy
import email.utils
import shutil
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed


def dominio_de_endereco(valor):
    """Domínio do endereço de um cabeçalho (From, Reply-To...), com nomes internacionais em punycode."""
    try:
        txt = str(email.header.make_header(email.header.decode_header(valor or '')))
    except Exception:
        txt = valor or ''
    _, addr = email.utils.parseaddr(txt)
    if '@' not in addr:
        m = re.search(r'@([^\s<>"\';,]+)', txt)
        dom = m.group(1) if m else ''
    else:
        dom = addr.rsplit('@', 1)[1]
    dom = dom.strip().strip('>').lower().rstrip('.')
    try:
        dom.encode('ascii')
    except UnicodeEncodeError:
        try:
            dom = dom.encode('idna').decode('ascii')
        except UnicodeError:
            return ''
    return dom if dominio_valido(dom) else ''


def ler_eml(caminho):
    """Só os cabeçalhos de que o cálculo precisa (o corpo não é lido)."""
    try:
        bruto = Path(caminho).read_bytes()
        corte = re.search(rb'\r?\n\r?\n', bruto)
        cab = (bruto[:corte.end()] if corte else bruto).decode('utf-8', 'replace')  # cabeçalhos UTF-8 crus (SMTPUTF8)
        msg = email.message_from_string(cab, policy=email.policy.compat32)
    except Exception as e:
        return {'erro': str(e)}
    h = lambda n: ' '.join(str(v) for v in (msg.get_all(n) or []))
    ar = ' ; '.join(str(v) for v in (msg.get_all('Authentication-Results') or []))
    rp = dominio_de_endereco(h('Return-Path'))
    if not rp:
        m = re.search(r'smtp\.mailfrom=(?:[^@\s;]*@)?([a-z0-9.-]+\.[a-z]{2,})', ar, re.I)
        rp = m.group(1).lower() if m else ''
    dk = []
    for m in re.finditer(r'(?:^|[;\s])dkim=([a-z]+)([^;]*)', ar, re.I):
        resto = m.group(2)
        d = re.search(r'header\.d=([^\s;]+)', resto, re.I)
        i = re.search(r'header\.i=([^\s;]+)', resto, re.I)
        sel = re.search(r'header\.s=([^\s;]+)', resto, re.I)
        dk.append({'res': m.group(1).lower(), 'd': (d.group(1) if d else re.sub(r'^.*@', '', i.group(1) if i else '')).lower(),
                   's': sel.group(1) if sel else ''})
    esc = next((x for x in dk if x['res'] == 'pass'), dk[0] if dk else None)
    seletor, dkd = (esc['s'], esc['d']) if esc else ('', '')
    assin = str(msg.get('DKIM-Signature') or '')
    if not seletor:
        m = re.search(r'(?:^|;)\s*s=([^;\s]+)', assin); seletor = m.group(1) if m else ''
    if not dkd:
        m = re.search(r'(?:^|;)\s*d=([^;\s]+)', assin); dkd = m.group(1).lower() if m else ''
    return {'from': dominio_de_endereco(h('From')), 'return_path': rp, 'reply_to': dominio_de_endereco(h('Reply-To')),
            'dkim_seletor': seletor, 'dkim_dominio': dkd}


class CacheDNS:
    def __init__(self, caminho):
        self.caminho, self.lock = Path(caminho), threading.Lock()
        try:
            self.d = json.loads(self.caminho.read_text(encoding='utf-8'))
        except (FileNotFoundError, json.JSONDecodeError):
            self.d = {}

    def tem(self, k):
        return k in self.d and not self.d[k].get('erro')

    def salvar(self):
        with self.lock:
            tmp = self.caminho.with_suffix('.tmp')
            tmp.write_text(json.dumps(self.d, ensure_ascii=False), encoding='utf-8')
            tmp.replace(self.caminho)


def consultar_txt(nome, tentativas=3):
    url = 'https://cloudflare-dns.com/dns-query?name=' + urllib.parse.quote(nome, safe='') + '&type=TXT'
    espera = 2
    for t in range(tentativas):
        try:
            req = urllib.request.Request(url, headers={'accept': 'application/dns-json', 'User-Agent': 'TCC-B-ablacao/1.0'})
            with urllib.request.urlopen(req, timeout=12) as r:
                data = json.loads(r.read() or b'{}')
            regs = [re.sub(r'^"|"$', '', re.sub(r'"\s+"', '', str(a.get('data'))))
                    for a in data.get('Answer') or [] if a.get('type') == 16]
            return {'status': data.get('Status'), 'registros': regs}
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, json.JSONDecodeError) as e:
            ultimo = str(e)
            if t < tentativas - 1:
                time.sleep(espera); espera *= 2
    return {'erro': ultimo}


def consultar_nomes(nomes, cache, workers=8):
    """Consulta o que falta no cache. Ctrl+C para e salva o que já veio (rodar de novo continua)."""
    faltam = [n for n in sorted(set(nomes)) if not cache.tem(n)]
    print(f'DNS: {len(set(nomes))} nomes, {len(set(nomes)) - len(faltam)} no cache, {len(faltam)} a consultar')
    if not faltam:
        return True
    feitos = erros = 0
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        futuros = {ex.submit(consultar_txt, n): n for n in faltam}
        for f in as_completed(futuros):
            r = f.result()
            cache.d[futuros[f]] = r
            feitos += 1; erros += bool(r.get('erro'))
            if feitos % 50 == 0 or feitos == len(faltam):
                print(f'\r  {feitos}/{len(faltam)} consultados, {erros} com erro', end='', flush=True)
                cache.salvar()
        print()
        return True
    except KeyboardInterrupt:
        print('\n  Interrompido: o que já foi consultado está salvo; rode de novo para continuar.')
        ex.shutdown(wait=False, cancel_futures=True)
        return False
    finally:
        cache.salvar()


def dns_txt(cache, nome):
    return cache.d.get(nome) if cache is not None else None


# ==========================================================================
# Indicadores de cada e-mail
# ==========================================================================
# Resultados que contam como "passou" e como "falhou" em cada verificação de autenticação
PASSOU = {'spf': {'pass'}, 'dkim': {'pass'}, 'dmarc': {'pass', 'bestguesspass'}}
FALHOU = {'spf': {'fail', 'hardfail', 'softfail', 'permerror'}, 'dkim': {'fail'}, 'dmarc': {'fail'}}
COMPS_AUT = {'spf': ('spf', 'spf_dns'), 'dkim': ('dkim', 'dkim_dns'), 'dmarc': ('dmarc', 'replyto')}


def indicadores(arquivo, enc, urls_email, aut, anx, max_urls, data_ref, eml=None, dns=None, pontuar_sem_dominio=True,
                regra_aut='nao_passou'):
    """Devolve (disponivel, motivos, info): disponivel[modulo] diz se o módulo tem dados para rodar;
    motivos[componente] = lista de (pontos, texto); info = valores de cada indicador da Tabela 1."""
    disp, mot, info = {}, defaultdict(list), {}

    # --- URLs: as N primeiras URLs válidas (sem o ruído w3.org, que a extensão também ignora)
    validas = [r for r in urls_email if (r.get('url') or '').strip() and r.get('status') != 'ignorado'
               and host_da_url(r['url'].strip())]
    if max_urls:
        validas = validas[:max_urls]
    disp['urls'] = disp['sb'] = bool(validas)

    sinais = {}
    for r in validas:
        sinais.update(sinais_url(r['url'].strip()))
    usa_enc = sim(enc.get('tem_encurtador_lista_extensao', ''))
    if usa_enc:
        sinais['encurtador'] = 'encurtador de URL (destino oculto)'
    if sinais:
        # na extensão, os sinais (com o encurtador) somam até 15 pontos; aqui cada um fica no seu componente
        # e o teto de 15 é aplicado no cálculo (ver pontos_modulo)
        for cod, txt in sinais.items():
            comp = 'encurtador' if cod == 'encurtador' else 'sinais'
            mot[comp].append((PESOS_SINAL_URL[cod], txt, 'sinal'))

    info['n_urls'] = len(validas)
    info['encurtador'] = ('sim (' + enc['servicos'].strip() + ')') if usa_enc and (enc.get('servicos') or '').strip() else ('sim' if usa_enc else 'não')
    info['sinais'] = ', '.join(k for k in sinais if k != 'encurtador') or '—'
    if not validas:
        info['certificado'] = 'sem URL'
    else:
        st = (validas[0].get('status') or '').strip()
        val = (validas[0].get('validade_mais_recente') or '').strip()[:10]
        info['certificado'] = ('vencido' if val and val < data_ref else 'válido') if st == 'ok' else \
            'sem certificado' if st == 'sem certificados' else 'host é IP' if st.startswith('ip') else 'erro na consulta'
    if validas:  # certificado do host da 1ª URL, como a extensão
        c = validas[0]
        if (c.get('status') or '') == 'ok':
            val = (c.get('validade_mais_recente') or '').strip()[:10]
            if val and val < data_ref:
                mot['certificado'].append((8, 'Certificado expirado', ''))
            idade = (c.get('idade_dias_primeiro_cert') or '').strip()
            if idade.lstrip('-').isdigit() and int(idade) < 30:
                mot['certificado'].append((4, 'Primeiro certificado do domínio há menos de 30 dias', ''))

    # --- Google Safe Browsing
    tipos = sorted({t.strip() for r in validas if (r.get('gsb_status') or '').strip() == 'listada'
                    for t in (r.get('gsb_ameacas') or 'listada').split(';') if t.strip()})
    info['gsb'] = 'sem URL' if not validas else ('listada (' + ', '.join(tipos) + ')' if tipos else 'não listada')
    if tipos:
        mot['safebrowsing'].append((40, f'Google Safe Browsing listou a URL ({", ".join(tipos)})', ''))

    # --- Autenticação
    eml = eml if eml and not eml.get('erro') else {}
    de = (eml.get('from') or (aut.get('from_dominio') or '')).strip().lower().rstrip('.')
    rp = (eml.get('return_path') or (aut.get('return_path_dominio') or '').strip() or
          (aut.get('spf_dominio') or '').strip()).lower().rstrip('.')
    rp = rp if dominio_valido(rp) else ''
    # Como a extensão (dominioDe || dominioMailFrom): se o From não tem um domínio válido, usa o do Return-Path
    dom = de if dominio_valido(de) else rp
    # Sem domínio válido no From nem no Return-Path: o remetente não pode ser autenticado. Por padrão SPF, DKIM e
    # DMARC rodam assim mesmo e pontuam essa ausência (regra própria desta análise; a extensão não pontuaria).
    disp['spf'] = disp['dkim'] = disp['dmarc'] = bool(dom) or pontuar_sem_dominio
    info['dominio'] = dom or '(sem domínio)'
    info['dominio_origem'] = 'From' if dom and dom == de else ('Return-Path' if dom else 'nenhum')
    info['spf'] = (aut.get('spf') or '').strip().lower() or 'ausente'
    info['dkim'] = (aut.get('dkim') or '').strip().lower() or 'ausente'
    info['dmarc'] = (aut.get('dmarc') or '').strip().lower() or 'ausente'

    spf = (aut.get('spf') or '').strip().lower()
    pts_spf = {'fail': 30, 'permerror': 30, 'softfail': 20, 'none': 15, 'neutral': 10, 'temperror': 5}
    if spf in pts_spf:
        mot['spf'].append((pts_spf[spf], f'SPF {spf} na mensagem', ''))
    if dom and rp and dominio_organizacional(rp) != dominio_organizacional(dom):
        mot['spf'].append((12, 'Return-Path em domínio diferente do From', ''))
    # registro SPF publicado (DNS), consultado no domínio do Return-Path, como a extensão
    info['spf_registro'] = '—'
    t = dns_txt(dns, rp or dom) if dom else None
    if t is not None:
        if t.get('erro'):
            info['spf_registro'] = 'erro na consulta'
        else:
            regs = [x for x in t['registros'] if re.match(r'v=spf1(\s|$)', x, re.I)]
            a = re.search(r'\s([+\-~?]?)all\b', regs[0], re.I) if regs else None
            todos = ((a.group(1) or '+') + 'all') if a else ''
            info['spf_registro'] = 'ausente' if not regs else (f'{len(regs)} registros' if len(regs) > 1 else (todos or 'sem all'))
            if todos == '+all':
                mot['spf_dns'].append((5, 'Registro SPF permissivo (+all)', ''))
            elif len(regs) > 1:
                mot['spf_dns'].append((5, 'Mais de um registro SPF publicado (inválido)', ''))
            if spf in ('', 'ausente') and not regs:
                mot['spf_dns'].append((20, 'Domínio sem registro SPF', ''))

    dkim = (aut.get('dkim') or '').strip().lower()
    seletor, dkd = eml.get('dkim_seletor', ''), eml.get('dkim_dominio', '')
    if dkim == 'fail':
        mot['dkim'].append((15, 'DKIM falhou na mensagem', ''))
    elif dkim == 'none' or (dkim in ('ausente', '') and not seletor):
        mot['dkim'].append((10, 'Mensagem sem assinatura DKIM', ''))
    info['dkim_chave'] = '—' if not eml else ('sem seletor' if not (seletor and dkd) else '—')
    t = dns_txt(dns, f'{seletor}._domainkey.{dkd}') if (seletor and dkd) else None
    if t is not None:
        if t.get('erro'):
            info['dkim_chave'] = 'erro na consulta'
        else:
            tem = any(re.search(r'v=DKIM1|(?:^|;)\s*p=', x, re.I) for x in t['registros'])
            info['dkim_chave'] = 'publicada' if tem else 'ausente'
            if not tem:
                mot['dkim_dns'].append((8, 'Chave pública DKIM não encontrada no DNS', ''))

    dmarc = (aut.get('dmarc') or '').strip().lower()
    pol_cab = (aut.get('dmarc_politica') or '').strip().lower()
    pol_cab = 'reject' if 'reject' in pol_cab else 'quarantine' if 'quarantine' in pol_cab else pol_cab
    # registro DMARC publicado (DNS): _dmarc.<domínio>, senão o do domínio organizacional (herdado)
    registro, erro_dns, consultado = None, False, False
    if dns is not None and dom:
        for nome in ('_dmarc.' + dom, '_dmarc.' + dominio_organizacional(dom)):
            t = dns_txt(dns, nome)
            if t is None:
                continue
            consultado = True
            if t.get('erro'):
                erro_dns = True; break
            regs = [x for x in t['registros'] if re.match(r'v=DMARC1', x, re.I)]
            if regs:
                registro = regs[0]; break
    if dmarc == 'fail':
        mot['dmarc'].append((30, 'DMARC falhou na mensagem', ''))
    elif consultado and not erro_dns:
        if not registro and dmarc not in ('pass',):
            mot['dmarc'].append((20, 'Domínio sem registro DMARC', ''))
    elif dmarc == 'none':  # sem DNS: o "dmarc=none" do receptor indica domínio sem DMARC
        mot['dmarc'].append((20, 'Domínio sem registro DMARC', ''))
    pol = pol_cab
    if registro:
        m = re.search(r'(?:^|;)\s*p=([a-z]+)', registro, re.I)
        if m:
            pol = m.group(1).lower()
    info['dmarc_politica'] = pol or '—'
    if pol == 'none':
        mot['dmarc'].append((13, 'Política DMARC p=none (não bloqueia)', ''))
    info['dmarc_registro'] = '—' if not consultado else ('erro na consulta' if erro_dns else ('publicado' if registro else 'ausente'))
    if not dom and pontuar_sem_dominio:
        mot['spf'].append((20, 'Remetente sem domínio válido no From e no Return-Path', ''))
        if dkim not in ('fail', 'none', 'ausente', ''):
            mot['dkim'].append((10, 'Assinatura DKIM sem domínio do remetente para alinhar', ''))
        if dmarc != 'fail' and not any('sem registro DMARC' in m[1] for m in mot['dmarc']):
            mot['dmarc'].append((20, 'DMARC não aplicável: remetente sem domínio', ''))
    rt = eml.get('reply_to', '')
    info['reply_to'] = rt or ('—' if eml else 'sem .eml')
    if dom and rt and dominio_organizacional(rt) != dominio_organizacional(dom):
        mot['replyto'].append((10, 'Reply-To em domínio diferente do From', ''))

    # Só pontua o que não passou: se a verificação passou, o módulo fica com 0 (nenhuma regra extra conta).
    # Com --apenas-falha, só pontua quando o resultado é de falha (fail/softfail/permerror; DKIM e DMARC fail).
    resultados = {'spf': spf, 'dkim': dkim, 'dmarc': dmarc}
    for mod, res in resultados.items():
        zera = res in PASSOU[mod] if regra_aut == 'nao_passou' else res not in FALHOU[mod]
        if zera:
            for c in COMPS_AUT[mod]:
                mot.pop(c, None)

    # --- Anexos (sempre roda)
    disp['anexos'] = True
    exts = [x.lstrip('.').lower() for x in (anx.get('extensoes_anexos') or '').split() if x.startswith('.')]
    risco = [x for x in exts if x in EXT_RISCO_ANEXO]
    info['pdf'] = 'sim' if sim(anx.get('tem_pdf', '')) or 'pdf' in exts else 'não'
    info['html'] = 'sim' if sim(anx.get('tem_html_anexo', '')) or {'html', 'htm'} & set(exts) else 'não'
    info['anexos'] = ' '.join('.' + x for x in exts) or '—' 
    flags = [k for k in ('tem_pdf', 'tem_html_anexo', 'tem_executavel', 'tem_compactado') if sim(anx.get(k, ''))]
    if risco or flags:
        rot = ', '.join(sorted(set(risco))) or ', '.join(f.replace('tem_', '') for f in flags)
        mot['anexos'].append((15, f'Anexo de risco ({rot})', ''))
        disfarce = sim(anx.get('tem_divergencia', ''))
        if len(risco) > 1 or disfarce:
            mot['anexos'].append((5, 'Tipo de anexo disfarçado' if disfarce else f'{len(risco)} anexos de risco', ''))
    return disp, mot, info


# ==========================================================================
# Score (mecânica do window.js, pesos da Tabela 1)
# ==========================================================================
def pontos_modulo(mod_id, mot, ativos):
    comps = [c for c, m in COMPONENTES if m == mod_id and c in ativos]
    if mod_id == 'urls':
        sinais = sum(p for c in comps if c in ('sinais', 'encurtador') for p, _, _ in mot.get(c, []))
        cert = sum(p for p, _, _ in mot.get('certificado', [])) if 'certificado' in comps else 0
        return min(sinais, 15) + cert
    return sum(p for c in comps for p, _, _ in mot.get(c, []))


def pontos_por_config(disp, mot, desativados):
    """Pontos (já limitados ao máximo) de cada módulo, ou None se o módulo não roda; None para o e-mail
    inteiro se nenhum módulo além de Anexos rodar."""
    ativos = {c for c, _ in COMPONENTES if c not in desativados}
    pts = []
    for m in MODULOS:
        if not disp[m['id']] or not any(c in ativos for c, mm in COMPONENTES if mm == m['id']):
            pts.append(None)
        else:
            pts.append(min(m['max'], pontos_modulo(m['id'], mot, ativos)))
    if all(p is None for m, p in zip(MODULOS, pts) if m['id'] != 'anexos'):
        return None
    return pts


def removidos(desativados):
    return [i for i, m in enumerate(MODULOS) if all(c in desativados for c, mm in COMPONENTES if mm == m['id'])]


def score(pts, rem, pesos, modo):
    """Igual ao scoreEmail() do relatório e ao calcularScore() da extensão."""
    if pts is None:
        return None
    soma = sum(pesos[i] for i, p in enumerate(pts) if p is not None)
    if modo == 'zerar':
        soma += sum(pesos[i] for i in rem)
    if soma <= 0:
        return 0
    total = sum(p / MODULOS[i]['max'] * (pesos[i] / soma * 100) for i, p in enumerate(pts) if p is not None)
    return min(100, math.floor(total + 0.5))


def fmt(v, c=1):
    return '' if v is None else f'{v:.{c}f}'.replace('.', ',')


# ==========================================================================
def main():
    ap = argparse.ArgumentParser(description='Ablação do score a partir dos CSVs coletados.')
    ap.add_argument('--pasta-csv', help='pasta com os 4 CSVs (acha cada um pelo nome)')
    ap.add_argument('--encurtadores'); ap.add_argument('--gsb'); ap.add_argument('--autenticacao'); ap.add_argument('--anexos')
    ap.add_argument('--saida', default='ablacao_csv', help='pasta de saída (padrão: ablacao_csv)')
    ap.add_argument('--max-urls', type=int, default=5, help='URLs consideradas por e-mail (padrão 5, como a extensão; 0 = todas)')
    ap.add_argument('--data-referencia', help='AAAA-MM-DD para decidir se o certificado venceu (padrão: data da consulta do GSB)')
    ap.add_argument('--modo', choices=('redistribuir', 'zerar'), default='redistribuir')
    ap.add_argument('--limiar', type=int, default=30, help='score mínimo para contar como detectado (padrão 30)')
    ap.add_argument('--pasta-eml', help='pasta com os .eml: lê From, Return-Path, Reply-To e seletor DKIM, e liga as '
                                       'verificações de DNS (registro SPF, chave DKIM, registro DMARC)')
    ap.add_argument('--apenas-falha', action='store_true',
                    help='SPF/DKIM/DMARC só pontuam com resultado de falha (fail, softfail, permerror). Padrão: pontuam '
                         'tudo que não passou (inclui none/ausente); com resultado pass o módulo fica sempre em 0')
    ap.add_argument('--nao-pontuar-sem-dominio', action='store_true',
                    help='e-mails sem domínio válido no From e no Return-Path ficam fora de SPF/DKIM/DMARC (como a '
                         'extensão), em vez de pontuar a ausência')
    ap.add_argument('--sem-dns', action='store_true', help='com --pasta-eml, usa só os cabeçalhos (não consulta o DNS)')
    ap.add_argument('--offline', action='store_true', help='não consulta o DNS; usa só o que já está no cache')
    args = ap.parse_args()

    f_enc = Path(args.encurtadores) if args.encurtadores else achar(args.pasta_csv, ['*encurtadores*.csv'], 'encurtadores')
    f_gsb = Path(args.gsb) if args.gsb else achar(args.pasta_csv, ['*_gsb.csv', '*gsb*.csv'], 'URLs/certificados/Safe Browsing')
    f_aut = Path(args.autenticacao) if args.autenticacao else achar(args.pasta_csv, ['*autenticacao*.csv'], 'autenticação')
    f_anx = Path(args.anexos) if args.anexos else achar(args.pasta_csv, ['*anexos*.csv'], 'anexos')
    print('CSVs usados:')
    for r, f in (('encurtadores', f_enc), ('URLs/cert/GSB', f_gsb), ('autenticação', f_aut), ('anexos', f_anx)):
        print(f'  {r:<14} {f}')

    enc = {nome_amostra(r['arquivo']): r for r in ler_csv(f_enc)}
    amostras = sorted(enc, key=num_amostra)
    urls = defaultdict(list)
    for r in ler_csv(f_gsb):
        urls[nome_amostra(r['arquivo'])].append(r)
    aut = {nome_amostra(r['arquivo']): r for r in ler_csv(f_aut)}
    anx = {nome_amostra(r['arquivo']): r for r in ler_csv(f_anx)}

    faltam = {k: [a for a in amostras if a not in d] for k, d in (('URLs/GSB', urls), ('autenticação', aut), ('anexos', anx))}
    print(f'\n{len(amostras)} amostras (de {amostras[0]} a {amostras[-1]}), definidas pelo CSV de encurtadores')
    for k, v in faltam.items():
        if v:
            print(f'  ! {len(v)} amostras sem linha no CSV de {k} (ex.: {", ".join(v[:3])}); contam como sem dados')

    data_ref = args.data_referencia or Counter((r.get('gsb_consultado_em') or '')[:10] for v in urls.values() for r in v
                                               if (r.get('gsb_consultado_em') or '')[:10]).most_common(1)[0][0]

    saida = Path(args.saida).expanduser()
    saida.mkdir(parents=True, exist_ok=True)

    # --- .eml e DNS (opcionais)
    emls, dns = {}, None
    if args.pasta_eml:
        pasta_eml = Path(args.pasta_eml).expanduser()
        for a in amostras:
            f = pasta_eml / a
            emls[a] = ler_eml(f) if f.exists() else {'erro': 'arquivo não encontrado'}
        nao = [a for a in amostras if emls[a].get('erro')]
        print(f'.eml lidos: {len(amostras) - len(nao)} de {len(amostras)}' + (f' (faltam/erro: {", ".join(nao[:3])}...)' if nao else ''))
        if not args.sem_dns:
            dns = CacheDNS(saida / 'cache_dns.json')
            nomes = set()
            for a in amostras:
                e, au = emls[a] if not emls[a].get('erro') else {}, aut.get(a, {})
                de = (e.get('from') or (au.get('from_dominio') or '')).strip().lower().rstrip('.')
                rp = (e.get('return_path') or (au.get('return_path_dominio') or '').strip() or (au.get('spf_dominio') or '').strip()).lower().rstrip('.')
                rp = rp if dominio_valido(rp) else ''
                dom = de if dominio_valido(de) else rp
                if not dom:
                    continue
                nomes |= {rp or dom, '_dmarc.' + dom, '_dmarc.' + dominio_organizacional(dom)}
                if e.get('dkim_seletor') and e.get('dkim_dominio'):
                    nomes.add(f"{e['dkim_seletor']}._domainkey.{e['dkim_dominio']}")
            if args.offline:
                print(f'DNS: modo offline, usando {sum(1 for n in nomes if dns.tem(n))} de {len(nomes)} nomes do cache')
            else:
                consultar_nomes(nomes, dns)
            pend = sum(1 for n in nomes if not dns.tem(n))
            if pend:
                print(f'  ! {pend} nomes sem resposta do DNS: rode de novo para completar (contam como "erro na consulta")')

    base, infos = [], []
    for a in amostras:
        disp, mot, info = indicadores(a, enc[a], urls.get(a, []), aut.get(a, {}), anx.get(a, {}), args.max_urls, data_ref,
                                      emls.get(a), dns, not args.nao_pontuar_sem_dominio,
                                      'falha' if args.apenas_falha else 'nao_passou')
        base.append((a, disp, mot))
        infos.append(info)

    # --- configurações: referência + uma linha por módulo/ferramenta removida
    # (sem .eml/DNS, as linhas das verificações que dependem deles não aparecem)
    indisponiveis = set()
    if not args.pasta_eml:
        indisponiveis |= {'replyto', 'dkim_dns', 'spf_dns'}
    elif dns is None:
        indisponiveis |= {'dkim_dns', 'spf_dns'}
    linhas = [l for l in LINHAS_TABELA if not (l[2] and set(l[1]) <= indisponiveis)]
    configs = [('Referência (todas as ferramentas)', [], False)] + linhas
    pesos = [m['peso'] for m in MODULOS]
    n = len(base)
    tabela, por_email = [], defaultdict(dict)
    ref_scores = None
    for rot, des, sub in configs:
        des = frozenset(des)
        rem = removidos(des)
        pts = [pontos_por_config(d, m, des) for _, d, m in base]
        sc = [score(p, rem, pesos, args.modo) for p in pts]
        if ref_scores is None:
            ref_scores = sc
        v = [s for s in sc if s is not None]
        det = sum(1 for s in v if s >= args.limiar)
        tabela.append({'rotulo': rot, 'sub': sub, 'des': des, 'rem': rem, 'pts': pts, 'scores': sc, 'det': det,
                       'taxa': 100 * det / n, 'media': statistics.mean(v) if v else None,
                       'perdidos': sum(1 for a, b in zip(ref_scores, sc)
                                       if a is not None and a >= args.limiar and not (b is not None and b >= args.limiar))})
        for (a, _, _), s in zip(base, sc):
            por_email[a][rot] = s
    ref = tabela[0]
    for t in tabela:
        t['dif'] = None if t is ref else t['taxa'] - ref['taxa']

    # --- terminal
    print(f'\nTABELA DA ABLAÇÃO ({n} e-mails, detectado = score >= {args.limiar}, modo {args.modo}, '
          f'pesos da Tabela 1, URLScan fora)')
    print(f'  {"Configuração":<36}{"Detectados":>11}{"Taxa (%)":>10}{"Dif. (p.p.)":>13}{"Média":>8}')
    for t in tabela:
        nome = ('   sem ' + t['rotulo']) if t['sub'] else t['rotulo']
        dif = '—' if t['dif'] is None else (f'{t["dif"]:+.1f}'.replace('.', ',') if abs(t['dif']) >= .05 else '0,0')
        print(f'  {nome:<36}{t["det"]:>11}{fmt(t["taxa"]):>10}{dif:>13}{fmt(t["media"]):>8}')

    # --- CSV e LaTeX da tabela
    p = lambda v: fmt(v, 1)
    dif = lambda v: '—' if v is None else (f'{v:+.1f}'.replace('.', ',') if abs(v) >= .05 else '0,0')
    with open(saida / 'tabela_ablacao.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(['Configuração', 'Detectados', 'Taxa de detecção (%)', 'Diferença para a referência (p.p.)',
                    'Score médio', 'Deixaram de ser detectados'])
        for t in tabela:
            w.writerow([('    sem ' + t['rotulo']) if t['sub'] else t['rotulo'], t['det'], p(t['taxa']), dif(t['dif']),
                        fmt(t['media']), '' if t is ref else t['perdidos']])
    tex = [r'\begin{table}[htb]', r'\centering',
           rf'\caption{{Ablação do \textit{{score}}: taxa de detecção ao remover cada módulo ({n} e-mails, \textit{{score}} $\geq$ {args.limiar}).}}',
           r'\label{tab:ablacao}', r'\begin{tabular}{lcc}', r'\hline',
           r'\textbf{Configuração} & \textbf{Taxa de detecção (\%)} & \textbf{Diferença (p.p.)} \\', r'\hline']
    for i, t in enumerate(tabela):
        nome = rf'\textbf{{{t["rotulo"]}}}' if i == 0 else (rf'\quad \textit{{sem {t["rotulo"]}}}' if t['sub'] else t['rotulo'])
        tex.append(f'{nome} & {p(t["taxa"])} & {dif(t["dif"]).replace("—", "--")} \\\\')
        if i == 0:
            tex.append(r'\hline')
    tex += [r'\hline', r'\end{tabular}', r'\end{table}']
    (saida / 'tabela_ablacao.tex').write_text('\n'.join(tex) + '\n', encoding='utf-8')

    # --- por e-mail
    with open(saida / 'scores_por_email.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(['arquivo'] + [f'{m["id"]}_pontos' for m in MODULOS] + [t['rotulo'] for t in tabela] + ['indicadores'])
        for i, (a, _, mot) in enumerate(base):
            pr = ref['pts'][i]
            w.writerow([a] + [('' if pr is None or pr[j] is None else pr[j]) for j in range(len(MODULOS))]
                       + ['' if por_email[a][t['rotulo']] is None else por_email[a][t['rotulo']] for t in tabela]
                       + [' | '.join(f'+{pt} {tx}' for c in mot for pt, tx, _ in mot[c])])

    # --- indicadores da Tabela 1 por amostra
    COLS = [('dominio', 'Domínio do remetente'), ('dominio_origem', 'Domínio veio do'), ('n_urls', 'URLs'),
            ('certificado', 'Certificado'), ('encurtador', 'Encurtador'), ('sinais', 'Sinais nas URLs'),
            ('gsb', 'Google Safe Browsing'), ('spf', 'SPF'), ('spf_registro', 'SPF (registro DNS)'),
            ('dkim', 'DKIM'), ('dkim_chave', 'DKIM (chave DNS)'), ('dmarc', 'DMARC (resultado)'),
            ('dmarc_politica', 'DMARC (política)'), ('dmarc_registro', 'DMARC (registro DNS)'),
            ('reply_to', 'Reply-To'), ('pdf', 'Anexo .pdf'), ('html', 'Anexo html'), ('anexos', 'Extensões dos anexos')]
    if not args.pasta_eml:
        COLS = [c for c in COLS if c[0] not in ('reply_to', 'dkim_chave', 'spf_registro', 'dmarc_registro')]
    elif dns is None:
        COLS = [c for c in COLS if c[0] not in ('dkim_chave', 'spf_registro', 'dmarc_registro')]
    with open(saida / 'indicadores_por_amostra.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(['Amostra'] + [r for _, r in COLS] + [f'{m["nome"]} (pts)' for m in MODULOS] + ['Score', 'Classe'])
        for i, ((a, _, _), info) in enumerate(zip(base, infos)):
            pr, s = ref['pts'][i], ref['scores'][i]
            classe = 'sem score' if s is None else 'baixo' if s < 30 else 'médio' if s < 70 else 'alto'
            w.writerow([a] + [info.get(k, '') for k, _ in COLS]
                       + [('' if pr is None or pr[j] is None else pr[j]) for j in range(len(MODULOS))]
                       + ['' if s is None else s, classe])

    # --- indicadores encontrados
    cont = Counter()
    for _, disp, mot in base:
        for c, lst in mot.items():
            if disp[MOD_DE[c]]:
                for pt, tx, _ in lst:
                    chave = re.sub(r' \(.*\)$', '', tx)  # junta "listou a URL (SOCIAL_ENGINEERING)" etc.
                    cont[(MOD_DE[c], chave, pt)] += 1
    nomes_mod = {m['id']: m['nome'] for m in MODULOS}
    ordem = {m['id']: i for i, m in enumerate(MODULOS)}
    indic = [{'modulo': nomes_mod[mo], 'motivo': tx, 'pontos': pt, 'n': k}
             for (mo, tx, pt), k in sorted(cont.items(), key=lambda x: (ordem[x[0][0]], -x[1]))]

    # --- relatório HTML
    sem_url = sum(1 for _, d, _ in base if not d['urls'])
    sem_dom = sum(1 for i in infos if i.get('dominio_origem') == 'nenhum')
    via_rp = sum(1 for i in infos if i.get('dominio_origem') == 'Return-Path')
    notas = [
        f'{n} amostras (de {amostras[0]} a {amostras[-1]}). Fonte: {f_enc.name}, {f_gsb.name}, {f_aut.name}, {f_anx.name}.',
        'Pesos e máximos da Tabela 1 do artigo e regras de pontuação da extensão. Detecção = score ≥ limiar (padrão 30).',
        ('SPF, DKIM e DMARC só pontuam com resultado de falha (SPF fail/softfail/permerror, DKIM fail, DMARC fail); '
         'qualquer outro resultado deixa o módulo em 0.' if args.apenas_falha else
         'SPF, DKIM e DMARC só pontuam quando a verificação não passou: com resultado pass (DMARC: pass ou bestguesspass) '
         'o módulo fica em 0, mesmo com Return-Path/Reply-To divergente, política p=none ou registro no DNS. '
         'Resultados none/ausente (sem SPF, sem assinatura, sem DMARC) pontuam.'),
        'O URLScan não está nos CSVs, então não entra nesta ablação; o módulo URLs usa sinais locais, encurtadores e certificados.',
        f'URLs consideradas por e-mail: {"todas" if not args.max_urls else f"as {args.max_urls} primeiras (como a extensão)"}; '
        f'o certificado avaliado é o do host da 1ª URL. Certificado expirado = vencido em {data_ref} (data da consulta).',
        f'{sem_url} e-mails sem nenhuma URL: neles URLs e Safe Browsing não rodam e o peso vai para os demais módulos.',
        f'{via_rp} e-mails sem domínio válido no From (vazio, sem extensão ou com caracteres quebrados): neles, '
        f'como na extensão, o domínio do remetente é o do Return-Path.',
        (f'{sem_dom} e-mails sem domínio válido nem no From nem no Return-Path: o remetente não pode ser autenticado, '
         f'então SPF (+20), DKIM (+10 se a assinatura "passou") e DMARC (+20) pontuam essa ausência. Regra desta '
         f'análise (a extensão deixaria esses módulos de fora); use --nao-pontuar-sem-dominio para comparar.'
         if not args.nao_pontuar_sem_dominio else
         f'{sem_dom} e-mails sem domínio válido nem no From nem no Return-Path: neles SPF, DKIM e DMARC não rodam.'),
        ('Reply-To, seletor DKIM e domínios lidos dos .eml; registro SPF (+all, duplicado, ausente), chave DKIM e '
         'registro DMARC consultados no DNS (Cloudflare DoH) agora, não na data do e-mail: domínios de phishing '
         'antigos que já expiraram aparecem sem registros, o que tende a aumentar esses indicadores.'
         if dns is not None else
         'Reply-To e seletor DKIM lidos dos .eml; sem consulta DNS (--sem-dns): chave DKIM ausente e SPF "+all" não entram.'
         if args.pasta_eml else
         'Sem os .eml (--pasta-eml): Reply-To divergente, chave DKIM ausente e SPF "+all" não entram no cálculo.'),
        'Base só com phishing: mede a taxa de detecção, não a de falsos positivos.',
    ]
    dados = {
        'n': n, 'modo': args.modo,
        'modulos': MODULOS,
        'configs': [{'rotulo': t['rotulo'], 'sub': t['sub'], 'removidos': t['rem'],
                     'emails': [None if x is None else x for x in t['pts']]} for t in tabela],
        'assinatura': f'csv|{n}|' + ','.join(f"{m['id']}={m['peso']}" for m in MODULOS),
        'meta': f'{n} e-mails ({amostras[0]} a {amostras[-1]}) · a partir dos CSVs · gerado em '
                f'{datetime.now().strftime("%d/%m/%Y %H:%M")} · pesos da Tabela 1',
        'notas': notas, 'indicadores': indic,
        'amostras': [{'a': a, **{k: info.get(k, '') for k, _ in COLS}} for (a, _, _), info in zip(base, infos)],
        'colunas': [{'id': k, 'rotulo': r} for k, r in COLS],
    }
    js = json.dumps(dados, ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/')
    html = RELATORIO_HTML.replace('__DADOS__', js).replace('est.limiar = Number(s.limiar) || 30', 'est.limiar = Number(s.limiar) || D.limiar')
    html = html.replace("const est = { pesos: original.slice(), modo: D.modo, limiar: 30 };",
                        f"const est = {{ pesos: original.slice(), modo: D.modo, limiar: {args.limiar} }};")
    (saida / 'relatorio.html').write_text(html, encoding='utf-8')

    print(f'\nArquivos em {saida.resolve()}:')
    print('  relatorio.html (abra no navegador) · tabela_ablacao.csv · tabela_ablacao.tex · scores_por_email.csv')
    print('  indicadores_por_amostra.csv (indicadores da Tabela 1 de cada amostra)')


RELATORIO_HTML = r'''<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TCC B · Ablação do score (CSVs)</title>
<style>
  :root {
    --bg: #f6f7f9; --card: #ffffff; --txt: #1d2330; --sub: #5b6475; --linha: #e3e6ec;
    --acento: #2f6fde; --acento-suave: #e6eefc; --ruim: #c2412d; --bom: #1f8a5b; --aviso-bg: #fff6e0; --aviso: #8a5a00;
    --barra: #2f6fde;
  }
  :root[data-tema=escuro] {
    color-scheme: dark;
    --bg: #12151b; --card: #1b1f27; --txt: #e6e9ef; --sub: #9aa3b2; --linha: #2c323d;
    --acento: #6ea0ff; --acento-suave: #24324d; --ruim: #ff8a75; --bom: #5fd3a0; --aviso-bg: #3a2f14; --aviso: #ffd27a;
    --barra: #6ea0ff;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--txt);
         font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", sans-serif; }
  header { background: var(--card); border-bottom: 1px solid var(--linha); padding: 18px 28px 0; position: relative; }
  #bt-tema { position: absolute; top: 16px; right: 24px; }
  body, .card, header, .kpi, input, select, textarea { transition: background-color .2s, color .2s, border-color .2s; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  .meta { color: var(--sub); font-size: 13px; margin-bottom: 14px; }
  nav { display: flex; gap: 4px; }
  nav button { border: 0; background: none; color: var(--sub); font: inherit; font-weight: 600; padding: 10px 16px;
               border-bottom: 3px solid transparent; cursor: pointer; }
  nav button.ativo { color: var(--acento); border-bottom-color: var(--acento); }
  main { max-width: 1060px; margin: 0 auto; padding: 24px 20px 60px; }
  section.aba { display: none; } section.aba.ativa { display: block; }
  .card { background: var(--card); border: 1px solid var(--linha); border-radius: 10px; padding: 18px 20px; margin-bottom: 20px; overflow-x: auto; }
  .card h2 { font-size: 16px; margin: 0 0 4px; }
  .card p.desc { color: var(--sub); font-size: 13px; margin: 0 0 14px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
  .kpi { border: 1px solid var(--linha); border-radius: 8px; padding: 10px 12px; }
  .kpi .v { font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .kpi .r { color: var(--sub); font-size: 12px; }
  table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
  th, td { padding: 7px 10px; border-bottom: 1px solid var(--linha); text-align: right; white-space: nowrap; }
  th:first-child, td:first-child { text-align: left; white-space: nowrap; }
  #tab-ind th:nth-child(2), #tab-ind td:nth-child(2) { text-align: left; white-space: normal; }
  thead th { white-space: normal; vertical-align: bottom; }
  thead th { font-size: 12px; text-transform: uppercase; letter-spacing: .03em; color: var(--sub); font-weight: 600; }
  tr.ref td { font-weight: 700; background: var(--acento-suave); }
  tr.sub td:first-child { padding-left: 30px; font-style: italic; color: var(--sub); }
  td.neg { color: var(--ruim); font-weight: 600; } td.pos { color: var(--bom); font-weight: 600; }
  .barra { display: inline-block; height: 8px; border-radius: 4px; background: var(--barra); vertical-align: middle; margin-right: 8px; opacity: .8; }
  .celbarra { min-width: 150px; }
  .aviso { background: var(--aviso-bg); color: var(--aviso); border-radius: 8px; padding: 10px 14px; margin-bottom: 18px; font-size: 14px; display: none; }
  .aviso.on { display: block; }
  .acoes { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
  button.bt { font: inherit; font-size: 13px; border: 1px solid var(--linha); background: var(--card); color: var(--txt);
              border-radius: 7px; padding: 7px 12px; cursor: pointer; }
  button.bt:hover { border-color: var(--acento); color: var(--acento); }
  button.bt.prim { background: var(--acento); color: #fff; border-color: var(--acento); }
  .pesos { display: grid; gap: 4px; }
  .peso { display: grid; grid-template-columns: 1.4fr 2fr 90px 110px; gap: 14px; align-items: center;
          padding: 10px 4px; border-bottom: 1px solid var(--linha); }
  .peso .nome b { display: block; } .peso .nome span { color: var(--sub); font-size: 12px; }
  .peso input[type=range] { width: 100%; accent-color: var(--acento); }
  .peso input[type=number], .opcoes input, .opcoes select { font: inherit; width: 100%; padding: 5px 8px; border-radius: 6px;
          border: 1px solid var(--linha); background: var(--bg); color: var(--txt); text-align: right; }
  .peso .ef { color: var(--sub); font-size: 13px; text-align: right; }
  .soma { margin-top: 12px; font-weight: 600; }
  .soma.erro { color: var(--ruim); } .soma.ok { color: var(--bom); }
  .opcoes { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; }
  .opcoes label { display: block; font-size: 13px; color: var(--sub); margin-bottom: 4px; }
  .opcoes select, .opcoes input { text-align: left; }
  .preview { margin-top: 14px; }
  .filtros { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  .filtros input, .filtros select { font: inherit; font-size: 14px; padding: 6px 10px; border-radius: 6px;
    border: 1px solid var(--linha); background: var(--bg); color: var(--txt); }
  .filtros input { flex: 1; min-width: 260px; }
  .rolagem { max-height: 70vh; overflow: auto; border: 1px solid var(--linha); border-radius: 8px; }
  #tab-am { font-size: 13px; }
  #tab-am th { position: sticky; top: 0; background: var(--card); cursor: pointer; user-select: none; z-index: 1; }
  #tab-am th:hover { color: var(--acento); }
  #tab-am td, #tab-am th { text-align: left; padding: 5px 8px; white-space: nowrap; }
  main.largo { max-width: none; padding-left: 24px; padding-right: 24px; }
  #tab-am td.n { text-align: right; }
  .v-ruim { color: var(--ruim); font-weight: 600; } .v-bom { color: var(--bom); } .v-neutro { color: var(--sub); }
  .cls { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; }
  .cls-alto { background: #c2412d22; color: var(--ruim); } .cls-medio { background: #e0a10022; color: #b07d00; }
  :root[data-tema=escuro] .cls-medio { color: #ffd27a; }
  .cls-baixo { background: #1f8a5b22; color: var(--bom); } .cls-sem { color: var(--sub); }
  .legenda { margin-top: 18px; padding: 14px 16px; border-radius: 8px; background: var(--bg); border: 1px solid var(--linha);
             font-size: 13.5px; line-height: 1.55; }
  .legenda h3 { font-size: 14px; margin: 0 0 6px; }
  .legenda p { margin: 0 0 10px; color: var(--sub); }
  .legenda dl { display: grid; grid-template-columns: 210px 1fr; gap: 8px 16px; margin: 0; }
  .legenda dt { font-weight: 600; }
  .legenda dd { margin: 0; color: var(--sub); }
  .legenda .exemplo { margin: 12px 0 0; padding-top: 10px; border-top: 1px dashed var(--linha); color: var(--txt); }
  @media (max-width: 700px) { .legenda dl { grid-template-columns: 1fr; } .legenda dd { margin-bottom: 6px; } }
  textarea { width: 100%; min-height: 150px; font: 12px/1.4 ui-monospace, monospace; background: var(--bg); color: var(--txt);
             border: 1px solid var(--linha); border-radius: 6px; padding: 8px; display: none; }
  @media (max-width: 700px) { .peso { grid-template-columns: 1fr 1fr; } }
</style>
</head>
<body>
<header>
  <button class="bt" id="bt-tema" type="button"></button>
  <h1>Ablação do <i>score</i> · TCC B</h1>
  <div class="meta" id="meta"></div>
  <nav>
    <button class="ativo" data-aba="estat">Estatísticas</button>
    <button data-aba="amostras">Indicadores por amostra</button>
    <button data-aba="pesos">Pesos dos módulos</button>
  </nav>
</header>
<main>
  <!-- ===================== ESTATÍSTICAS ===================== -->
  <section class="aba ativa" id="aba-estat">
    <div class="aviso" id="aviso-pesos"></div>

    <div class="card" id="card-notas">
      <h2>Sobre os dados</h2>
      <ul id="notas" class="desc" style="margin:6px 0 0;padding-left:18px;color:var(--sub);font-size:13px"></ul>
    </div>

    <div class="card">
      <h2>Referência (todas as ferramentas)</h2>
      <p class="desc" id="desc-ref"></p>
      <div class="kpis" id="kpis"></div>
    </div>

    <div class="card">
      <h2>Ablação: taxa de detecção ao remover cada módulo</h2>
      <p class="desc" id="desc-abl"></p>
      <table id="tab-abl"></table>
      <div class="acoes">
        <button class="bt" id="bt-csv">Baixar CSV</button>
        <button class="bt" id="bt-tex">Mostrar LaTeX</button>
      </div>
      <textarea id="tex" readonly></textarea>

      <div class="legenda">
        <h3>Como ler esta tabela</h3>
        <p>Cada linha recalcula o <i>score</i> dos e-mails <b>sem</b> o módulo indicado (as linhas recuadas tiram só uma
          ferramenta de dentro de URLs) e compara com a <b>Referência</b>, que usa todos os módulos.</p>
        <dl>
          <dt>Configuração</dt>
          <dd>Qual módulo foi removido. A Referência é o cálculo completo, com todos ligados.</dd>
          <dt>Taxa de detecção (%)</dt>
          <dd>Porcentagem dos e-mails da base que ficaram com <i>score</i> ≥ <span class="lim"></span>
            (risco médio ou alto), isto é, que a ferramenta marcaria como suspeitos.</dd>
          <dt>Diferença (p.p.)</dt>
          <dd>Taxa de detecção da linha menos a da Referência, em pontos percentuais.
            <span class="v-ruim">Negativo</span>: sem o módulo, menos phishing é detectado, ou seja, ele contribui.
            <span class="v-bom">Positivo</span>: sem o módulo, mais e-mails passam do limiar; acontece quando o módulo
            quase nunca acusa, mas tem peso alto, e por isso puxa o <i>score</i> dos demais e-mails para baixo
            (no modo "redistribuir", o peso dele vai para os módulos que pontuam).
            Zero: o módulo não muda quais e-mails são detectados.</dd>
          <dt>Score médio</dt>
          <dd>Média do <i>score</i> (0 a 100) de todos os e-mails com <i>score</i>. Mostra o efeito do módulo mesmo
            quando nenhum e-mail cruza o limiar.</dd>
          <dt>Dif. média</dt>
          <dd><i>Score</i> médio da linha menos o da Referência. Um módulo pode mudar pouco a detecção e muito a
            média: ele soma pontos em muitos e-mails, mas raramente o suficiente para passar do limiar.</dd>
          <dt>Deixaram de ser detectados</dt>
          <dd>Quantos e-mails eram detectados na Referência e, sem o módulo, ficaram abaixo do limiar.
            São os phishings que dependem daquele módulo para serem pegos.</dd>
          <dt>Mudaram de classe</dt>
          <dd>Quantos e-mails trocaram de classe de risco (baixo &lt; 30, médio 30–69, alto ≥ 70), <b>para cima ou
            para baixo</b>. Por isso pode ser maior que a coluna anterior: inclui também os que subiram.</dd>
        </dl>
        <p class="exemplo" id="exemplo-abl"></p>
      </div>
    </div>

    <div class="card">
      <h2>Distribuição por classe de risco</h2>
      <p class="desc">Baixo &lt; 30 · Médio 30–69 · Alto ≥ 70 (limites da extensão).</p>
      <table id="tab-classes"></table>
    </div>

    <div class="card">
      <h2>Indicadores encontrados na base</h2>
      <p class="desc">Quantos e-mails dispararam cada regra de pontuação (antes de aplicar máximos e pesos).</p>
      <table id="tab-ind"></table>
    </div>

    <div class="card">
      <h2>Resumo por módulo (referência)</h2>
      <p class="desc">Executado = o módulo teve dados para pontuar. Contribuição = pontos levados ao <i>score</i> final, com os pesos atuais.</p>
      <table id="tab-mod"></table>
    </div>
  </section>

  <!-- ===================== AMOSTRAS ===================== -->
  <section class="aba" id="aba-amostras">
    <div class="card">
      <h2>Indicadores da Tabela 1 por amostra</h2>
      <p class="desc">Valor de cada indicador em cada amostra. Pontos, score e classe usam os pesos atuais
        (aba "Pesos dos módulos"). Clique no título de uma coluna para ordenar.</p>
      <div class="filtros">
        <input type="search" id="busca" placeholder="Buscar amostra, domínio ou valor (ex.: sample-19, fail, t.co)">
        <select id="filtro-classe">
          <option value="">Todas as classes</option><option value="alto">Risco alto</option>
          <option value="medio">Risco médio</option><option value="baixo">Risco baixo</option><option value="sem">Sem score</option>
        </select>
        <button class="bt" id="bt-csv-am">Baixar CSV</button>
        <span id="cont-am" class="desc"></span>
      </div>
      <div class="rolagem"><table id="tab-am"></table></div>
    </div>
  </section>

  <!-- ===================== PESOS ===================== -->
  <section class="aba" id="aba-pesos">
    <div class="card">
      <h2>Pesos dos módulos</h2>
      <p class="desc">Ao mudar um peso, todas as tabelas da aba Estatísticas são recalculadas na hora (sem refazer consultas).
        Como na extensão, cada peso é dividido pela soma dos pesos dos módulos executados; a coluna "Efetivo" mostra o peso real
        quando todos os módulos rodam.</p>
      <div class="pesos" id="pesos"></div>
      <div class="soma" id="soma"></div>
      <div class="acoes">
        <button class="bt prim" id="bt-ver">Ver estatísticas</button>
        <button class="bt" id="bt-norm">Ajustar para somar 100%</button>
        <button class="bt" id="bt-rest">Restaurar pesos originais</button>
      </div>
    </div>
    <div class="card">
      <h2>Opções do cálculo</h2>
      <div class="opcoes">
        <div>
          <label for="modo">Ao remover um módulo inteiro</label>
          <select id="modo">
            <option value="redistribuir">Redistribuir o peso entre os demais</option>
            <option value="zerar">Zerar a contribuição (peso mantido)</option>
          </select>
        </div>
        <div>
          <label for="limiar">Considerar detectado a partir do score</label>
          <input type="number" id="limiar" min="1" max="100" step="1">
        </div>
      </div>
      <div class="preview" id="preview"></div>
    </div>
  </section>
</main>

<script>
// ---------------------------------------------------------------- tema (claro/escuro)
(function () {
  let tema = null;
  try { tema = localStorage.getItem('tccb_relatorio_tema'); } catch (e) { /* sem armazenamento */ }
  if (tema !== 'claro' && tema !== 'escuro') tema = matchMedia('(prefers-color-scheme: dark)').matches ? 'escuro' : 'claro';
  const aplicar = t => {
    document.documentElement.setAttribute('data-tema', t);
    document.getElementById('bt-tema').textContent = t === 'escuro' ? '☀️ Modo claro' : '🌙 Modo escuro';
  };
  aplicar(tema);
  document.getElementById('bt-tema').addEventListener('click', () => {
    tema = tema === 'escuro' ? 'claro' : 'escuro';
    aplicar(tema);
    try { localStorage.setItem('tccb_relatorio_tema', tema); } catch (e) { /* ignora */ }
  });
})();

const D = __DADOS__;

// ---------------------------------------------------------------- estado
const CHAVE = 'tccb_relatorio_pesos_v1';
const original = D.modulos.map(m => m.peso);
const est = { pesos: original.slice(), modo: D.modo, limiar: 30 };
try {
  const s = JSON.parse(localStorage.getItem(CHAVE) || 'null');
  if (s && Array.isArray(s.pesos) && s.pesos.length === original.length && s.assinatura === D.assinatura) {
    est.pesos = s.pesos.map(Number); est.modo = s.modo || est.modo; est.limiar = Number(s.limiar) || 30;
  }
} catch (e) { /* sem armazenamento: usa o padrão */ }
function gravar() {
  try { localStorage.setItem(CHAVE, JSON.stringify({ ...est, assinatura: D.assinatura })); } catch (e) { /* ignora */ }
}

// ---------------------------------------------------------------- cálculo (mesma fórmula do window.js / score_lote.py)
const IDX_ANEXOS = D.modulos.findIndex(m => m.id === 'anexos');
const MAX = D.modulos.map(m => m.max);

function scoreEmail(pts, removidos, pesos, modo) {
  if (!pts) return null;
  let soma = 0, rede = false;
  for (let i = 0; i < pts.length; i++) if (pts[i] !== null) { soma += pesos[i]; if (i !== IDX_ANEXOS) rede = true; }
  if (!rede) return null;
  if (modo === 'zerar') for (const r of removidos) soma += pesos[r];
  if (soma <= 0) return 0;
  let total = 0;
  for (let i = 0; i < pts.length; i++) if (pts[i] !== null) total += pts[i] / MAX[i] * (pesos[i] / soma * 100);
  return Math.min(100, Math.round(total));
}

const classe = s => s === null ? 'sem' : s < 30 ? 'baixo' : s < 70 ? 'medio' : 'alto';
const mediana = v => { if (!v.length) return null; const o = v.slice().sort((a, b) => a - b), m = o.length >> 1;
                       return o.length % 2 ? o[m] : (o[m - 1] + o[m]) / 2; };

function calcular() {
  const n = D.n;
  const res = D.configs.map(c => {
    const scores = c.emails.map(p => scoreEmail(p, c.removidos, est.pesos, est.modo));
    const v = scores.filter(s => s !== null);
    const cls = scores.map(classe);
    const cont = { alto: 0, medio: 0, baixo: 0, sem: 0 };
    cls.forEach(k => cont[k]++);
    const det = v.filter(s => s >= est.limiar).length;
    return { c, scores, cls, cont, det, taxa: 100 * det / n, media: v.length ? v.reduce((a, b) => a + b, 0) / v.length : null,
             mediana: mediana(v), comScore: v.length };
  });
  const ref = res[0];
  res.forEach(r => {
    r.dif = r === ref ? null : r.taxa - ref.taxa;
    r.difMedia = r === ref || r.media === null || ref.media === null ? null : r.media - ref.media;
    r.mudaram = r.cls.reduce((t, k, i) => t + (k !== ref.cls[i] ? 1 : 0), 0);
    r.perdidos = r.scores.reduce((t, s, i) => t + ((ref.scores[i] !== null && ref.scores[i] >= est.limiar) &&
                                                   !(s !== null && s >= est.limiar) ? 1 : 0), 0);
  });
  return res;
}

// ---------------------------------------------------------------- formatação
const nf = (v, c = 1) => v === null || v === undefined || Number.isNaN(v) ? '—'
  : v.toLocaleString('pt-BR', { minimumFractionDigits: c, maximumFractionDigits: c });
const sinal = (v, c = 1) => v === null ? '—' : (Math.abs(v) < 0.05 ? nf(0, c) : (v > 0 ? '+' : '−') + nf(Math.abs(v), c));
const el = (tag, attrs = {}, ...filhos) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (k === 'class') e.className = v; else e.setAttribute(k, v); }
  filhos.forEach(f => e.append(f instanceof Node ? f : document.createTextNode(String(f))));
  return e;
};
const pesosSaoOriginais = () => est.pesos.every((p, i) => Math.abs(p - original[i]) < 1e-9);

// ---------------------------------------------------------------- render: estatísticas
function renderEstat() {
  const res = calcular();
  const ref = res[0];
  const soma = est.pesos.reduce((a, b) => a + b, 0);

  const av = document.getElementById('aviso-pesos');
  const pers = !pesosSaoOriginais();
  av.classList.toggle('on', pers || est.modo !== D.modo || est.limiar !== 30);
  av.textContent = 'Calculado com ' + (pers ? 'pesos personalizados (' + D.modulos.map((m, i) => m.nome + ' ' + nf(est.pesos[i], 1) + '%').join(' · ') + ')' : 'os pesos originais')
    + (est.modo !== D.modo ? ' · modo ' + est.modo : '') + (est.limiar !== 30 ? ' · detecção a partir de ' + est.limiar : '')
    + '. Altere na aba "Pesos dos módulos".';

  document.getElementById('desc-ref').textContent =
    `${D.n} e-mails de phishing · detectado = score ≥ ${est.limiar} · soma dos pesos ${nf(soma, 1)}%`;
  const kp = document.getElementById('kpis'); kp.replaceChildren();
  [['Taxa de detecção', nf(ref.taxa) + '%', `${ref.det} de ${D.n} e-mails`],
   ['Score médio', nf(ref.media), `mediana ${nf(ref.mediana)}`],
   ['Risco alto (≥ 70)', ref.cont.alto, nf(100 * ref.cont.alto / D.n) + '%'],
   ['Risco médio (30–69)', ref.cont.medio, nf(100 * ref.cont.medio / D.n) + '%'],
   ['Risco baixo (< 30)', ref.cont.baixo, nf(100 * ref.cont.baixo / D.n) + '%'],
   ['Sem score', ref.cont.sem, 'nenhum módulo de rede executado']]
    .forEach(([r, v, s]) => kp.append(el('div', { class: 'kpi' }, el('div', { class: 'r' }, r), el('div', { class: 'v' }, v), el('div', { class: 'r' }, s))));

  document.getElementById('desc-abl').textContent =
    `Cada linha remove um módulo (ou, recuado, uma ferramenta dentro de URLs) e mantém todos os demais. ` +
    `Diferença em pontos percentuais em relação à referência; negativo = o módulo contribui para a detecção. Modo: ${est.modo}.`;
  const t = document.getElementById('tab-abl'); t.replaceChildren();
  t.append(el('thead', {}, el('tr', {}, ...['Configuração', 'Taxa de detecção (%)', 'Diferença (p.p.)', 'Score médio',
    'Dif. média', 'Deixaram de ser detectados', 'Mudaram de classe'].map(h => el('th', {}, h)))));
  t.querySelectorAll('thead th').forEach((th, i) => { if (i > 0) th.style.maxWidth = '120px'; });
  const tb = el('tbody');
  res.forEach((r, i) => {
    const tr = el('tr', { class: i === 0 ? 'ref' : (r.c.sub ? 'sub' : '') });
    const bar = el('td', { class: 'celbarra' }, el('span', { class: 'barra', style: `width:${Math.max(1, r.taxa * 0.8)}px` }), nf(r.taxa));
    const cd = el('td', { class: r.dif === null ? '' : (r.dif < -0.05 ? 'neg' : r.dif > 0.05 ? 'pos' : '') }, sinal(r.dif));
    tr.append(el('td', {}, (r.c.sub ? 'sem ' : '') + r.c.rotulo), bar, cd, el('td', {}, nf(r.media)),
              el('td', {}, sinal(r.difMedia, 2)), el('td', {}, i ? r.perdidos : '—'), el('td', {}, i ? r.mudaram : '—'));
    tb.append(tr);
  });
  t.append(tb);

  const tc = document.getElementById('tab-classes'); tc.replaceChildren();
  tc.append(el('thead', {}, el('tr', {}, ...['Configuração', 'Alto', 'Médio', 'Baixo', 'Sem score'].map(h => el('th', {}, h)))));
  const tcb = el('tbody');
  const pc = (k, r) => `${r.cont[k]} (${nf(100 * r.cont[k] / D.n)}%)`;
  res.forEach((r, i) => tcb.append(el('tr', { class: i === 0 ? 'ref' : (r.c.sub ? 'sub' : '') },
    el('td', {}, (r.c.sub ? 'sem ' : '') + r.c.rotulo), el('td', {}, pc('alto', r)), el('td', {}, pc('medio', r)),
    el('td', {}, pc('baixo', r)), el('td', {}, pc('sem', r)))));
  tc.append(tcb);

  // resumo por módulo (configuração de referência)
  const tm = document.getElementById('tab-mod'); tm.replaceChildren();
  tm.append(el('thead', {}, el('tr', {}, ...['Módulo', 'Máx.', 'Peso', 'Executado', 'Com pontos', 'Média de pontos', 'Contribuição média'].map(h => el('th', {}, h)))));
  const tmb = el('tbody');
  const cref = D.configs[0];
  D.modulos.forEach((m, i) => {
    let exe = 0, comp = 0, somaP = 0, somaC = 0;
    cref.emails.forEach(p => {
      if (!p || p[i] === null) return;
      exe++; if (p[i] > 0) comp++; somaP += p[i];
      let s = 0; p.forEach((x, j) => { if (x !== null) s += est.pesos[j]; });
      if (s > 0) somaC += p[i] / MAX[i] * (est.pesos[i] / s * 100);
    });
    tmb.append(el('tr', {}, el('td', {}, m.nome), el('td', {}, m.max), el('td', {}, nf(est.pesos[i]) + '%'),
      el('td', {}, nf(100 * exe / D.n) + '%'), el('td', {}, nf(100 * comp / D.n) + '%'),
      el('td', {}, exe ? nf(somaP / exe, 2) : '—'), el('td', {}, exe ? nf(somaC / exe, 2) : '—')));
  });
  tm.append(tmb);

  window._ultimo = res;
  atualizarTex();
  document.querySelectorAll('.lim').forEach(x => { x.textContent = est.limiar; });
  const cand = res.slice(1).filter(r => !r.c.sub);
  const ex = cand.slice().sort((a, b) => (a.dif - b.dif) || ((a.difMedia ?? 0) - (b.difMedia ?? 0)))[0];
  if (ex) {
    const nome = ex.c.rotulo.replace(/^Sem /, '');
    document.getElementById('exemplo-abl').innerHTML = '';
    document.getElementById('exemplo-abl').append(
      el('b', {}, 'Exemplo com os números atuais: '),
      `sem ${nome}, a taxa de detecção vai de ${nf(ref.taxa)}% para ${nf(ex.taxa)}% (diferença de ${sinal(ex.dif)} p.p.), ` +
      `o score médio vai de ${nf(ref.media)} para ${nf(ex.media)} (${sinal(ex.difMedia, 2)}), ` +
      `${ex.perdidos} e-mail(s) deixaram de ser detectados e ${ex.mudaram} mudaram de classe. ` +
      (ex.dif < -0.05 ? `Ou seja, ${nome} é o módulo que mais contribui para a detecção nesta base.`
                      : 'Nenhum módulo, ao sair, reduz a detecção com os pesos atuais.'));
  }
}

function atualizarTex() {
  const res = window._ultimo;
  const L = ['\\begin{table}[htb]', '\\centering',
    `\\caption{Ablação do \\textit{score}: taxa de detecção ao remover cada módulo (${D.n} e-mails, \\textit{score} $\\geq$ ${est.limiar}).}`,
    '\\label{tab:ablacao}', '\\begin{tabular}{lcc}', '\\hline',
    '\\textbf{Configuração} & \\textbf{Taxa de detecção (\\%)} & \\textbf{Diferença (p.p.)} \\\\', '\\hline'];
  res.forEach((r, i) => {
    const nome = i === 0 ? `\\textbf{${r.c.rotulo}}` : r.c.sub ? `\\quad \\textit{sem ${r.c.rotulo}}` : r.c.rotulo;
    L.push(`${nome} & ${nf(r.taxa)} & ${r.dif === null ? '--' : sinal(r.dif).replace('−', '-')} \\\\`);
    if (i === 0) L.push('\\hline');
  });
  L.push('\\hline', '\\end{tabular}', '\\end{table}');
  document.getElementById('tex').value = L.join('\n');
}

function baixarCsv() {
  const res = window._ultimo;
  const linhas = [['Configuração', 'Taxa de detecção (%)', 'Diferença (p.p.)', 'Score médio', 'Deixaram de ser detectados', 'Mudaram de classe']];
  res.forEach((r, i) => linhas.push([(r.c.sub ? '    sem ' : '') + r.c.rotulo, nf(r.taxa), sinal(r.dif).replace('−', '-'),
    nf(r.media), i ? r.perdidos : '', i ? r.mudaram : '']));
  const csv = '﻿' + linhas.map(l => l.map(x => `"${String(x).replace(/"/g, '""')}"`).join(';')).join('\n');
  const a = el('a', { href: URL.createObjectURL(new Blob([csv], { type: 'text/csv' })), download: 'tabela_ablacao_pesos_atuais.csv' });
  document.body.append(a); a.click(); a.remove();
}

// ---------------------------------------------------------------- render: pesos
function renderPesos() {
  const box = document.getElementById('pesos'); box.replaceChildren();
  D.modulos.forEach((m, i) => {
    const rng = el('input', { type: 'range', min: '0', max: '100', step: '0.5', value: est.pesos[i], 'aria-label': 'Peso ' + m.nome });
    const num = el('input', { type: 'number', min: '0', max: '100', step: '0.5', value: est.pesos[i], 'aria-label': 'Peso ' + m.nome });
    const ef = el('div', { class: 'ef', id: 'ef-' + i });
    const mudar = v => { v = Math.max(0, Math.min(100, Number(v) || 0)); est.pesos[i] = v; rng.value = v; num.value = v; aoMudar(); };
    rng.addEventListener('input', () => mudar(rng.value));
    num.addEventListener('change', () => mudar(num.value));
    box.append(el('div', { class: 'peso' },
      el('div', { class: 'nome' }, el('b', {}, m.nome), el('span', {}, `máx. ${m.max} pts · original ${nf(original[i])}%`)),
      rng, num, ef));
  });
  document.getElementById('modo').value = est.modo;
  document.getElementById('limiar').value = est.limiar;
  atualizarSoma();
}

function atualizarSoma() {
  const soma = est.pesos.reduce((a, b) => a + b, 0);
  D.modulos.forEach((m, i) => {
    document.getElementById('ef-' + i).textContent = 'efetivo ' + (soma > 0 ? nf(100 * est.pesos[i] / soma) : '0,0') + '%';
  });
  const s = document.getElementById('soma');
  const ok = Math.abs(soma - 100) < 0.05;
  s.className = 'soma ' + (ok ? 'ok' : 'erro');
  s.textContent = `Soma dos pesos: ${nf(soma)}%` + (ok ? ' ✓' : ' — diferente de 100%: os pesos são divididos pela soma (veja "efetivo").');
  const ref = window._ultimo && window._ultimo[0];
  if (ref) document.getElementById('preview').textContent =
    `Com estes pesos: taxa de detecção ${nf(ref.taxa)}% (${ref.det} de ${D.n}) · score médio ${nf(ref.media)}.`;
}

// ---------------------------------------------------------------- aba amostras
const am = { ordem: 'score', dir: -1 };
const RUINS = new Set(['fail', 'permerror', 'softfail', 'vencido', 'none', 'sim', 'host é ip', '+all', 'ausente', '?all', 'sem all']);
const BONS = new Set(['pass', 'válido', 'não', 'não listada', 'bestguesspass', 'reject', 'quarantine', 'publicada', 'publicado', '-all', '~all']);
function tom(col, v) {
  const x = String(v).toLowerCase();
  if (col === 'gsb') return x.startsWith('listada') ? 'v-ruim' : x === 'não listada' ? 'v-bom' : 'v-neutro';
  if (col === 'encurtador' || col === 'pdf' || col === 'html') return x.startsWith('sim') ? 'v-ruim' : 'v-neutro';
  if (col === 'dmarc_politica') return x === 'none' ? 'v-ruim' : BONS.has(x) ? 'v-bom' : 'v-neutro';
  if (col === 'dkim' && x === 'none') return 'v-ruim';
  if (/^\d+ registros$/.test(x)) return 'v-ruim';
  if (col === 'reply_to' || col === 'dominio' || col === 'dominio_origem') return 'v-neutro';
  if (RUINS.has(x)) return 'v-ruim';
  if (BONS.has(x)) return 'v-bom';
  return 'v-neutro';
}
const ROT_CLS = { alto: 'Alto', medio: 'Médio', baixo: 'Baixo', sem: 'Sem score' };

function linhasAmostras() {
  if (!D.amostras) return [];
  const cref = D.configs[0];
  return D.amostras.map((x, i) => {
    const pts = cref.emails[i];
    const s = scoreEmail(pts, cref.removidos, est.pesos, est.modo);
    return { ...x, pts, score: s, classe: classe(s) };
  });
}

function renderAmostras() {
  const t = document.getElementById('tab-am');
  if (!D.amostras) { document.querySelector('nav button[data-aba=amostras]').style.display = 'none'; return; }
  const q = document.getElementById('busca').value.trim().toLowerCase();
  const fc = document.getElementById('filtro-classe').value;
  let L = linhasAmostras();
  if (fc) L = L.filter(r => r.classe === fc);
  if (q) L = L.filter(r => [r.a, ...D.colunas.map(c => r[c.id])].join(' ').toLowerCase().includes(q));
  const num = k => k === 'score' || k === 'n_urls' || k.startsWith('pts');
  const val = (r, k) => k === 'score' ? (r.score === null ? -1 : r.score) : k === 'a' ? Number((r.a.match(/\d+/) || [0])[0])
    : k.startsWith('pts') ? (r.pts && r.pts[+k.slice(3)] !== null ? r.pts[+k.slice(3)] : -1) : r[k];
  L.sort((x, y) => { const a = val(x, am.ordem), b = val(y, am.ordem);
    return (typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), 'pt')) * am.dir; });

  const cols = [{ id: 'a', rotulo: 'Amostra' }, ...D.colunas,
    ...D.modulos.map((m, j) => ({ id: 'pts' + j, rotulo: m.nome + ' (pts)' })),
    { id: 'score', rotulo: 'Score' }, { id: 'classe', rotulo: 'Classe' }];
  t.replaceChildren();
  const hr = el('tr');
  cols.forEach(c => {
    const th = el('th', {}, c.rotulo + (am.ordem === c.id ? (am.dir > 0 ? ' ▲' : ' ▼') : ''));
    th.addEventListener('click', () => { am.dir = am.ordem === c.id ? -am.dir : (num(c.id) ? -1 : 1); am.ordem = c.id; renderAmostras(); });
    hr.append(th);
  });
  t.append(el('thead', {}, hr));
  const tb = el('tbody');
  const frag = document.createDocumentFragment();
  L.forEach(r => {
    const tr = el('tr');
    tr.append(el('td', {}, r.a));
    D.colunas.forEach(c => tr.append(el('td', { class: (c.id === 'n_urls' ? 'n ' : '') + tom(c.id, r[c.id]) }, r[c.id])));
    D.modulos.forEach((m, j) => tr.append(el('td', { class: 'n' }, !r.pts || r.pts[j] === null ? '—' : r.pts[j])));
    tr.append(el('td', { class: 'n' }, r.score === null ? '—' : r.score));
    tr.append(el('td', {}, el('span', { class: 'cls cls-' + r.classe }, ROT_CLS[r.classe])));
    frag.append(tr);
  });
  tb.append(frag); t.append(tb);
  document.getElementById('cont-am').textContent = `${L.length} de ${D.amostras.length} amostras`;
  window._amostrasVisiveis = { cols, L };
}

function baixarCsvAmostras() {
  const { cols, L } = window._amostrasVisiveis;
  const linhas = [cols.map(c => c.rotulo)];
  L.forEach(r => linhas.push(cols.map(c => c.id === 'a' ? r.a : c.id === 'score' ? (r.score ?? '') : c.id === 'classe' ? ROT_CLS[r.classe]
    : c.id.startsWith('pts') ? (r.pts && r.pts[+c.id.slice(3)] !== null ? r.pts[+c.id.slice(3)] : '') : r[c.id])));
  const csv = '\ufeff' + linhas.map(l => l.map(x => `"${String(x).replace(/"/g, '""')}"`).join(';')).join('\n');
  const a = el('a', { href: URL.createObjectURL(new Blob([csv], { type: 'text/csv' })), download: 'indicadores_por_amostra.csv' });
  document.body.append(a); a.click(); a.remove();
}
document.getElementById('busca').addEventListener('input', renderAmostras);
document.getElementById('filtro-classe').addEventListener('change', renderAmostras);
document.getElementById('bt-csv-am').addEventListener('click', baixarCsvAmostras);

function aoMudar() { gravar(); renderEstat(); atualizarSoma(); renderAmostras(); }

// ---------------------------------------------------------------- eventos
document.querySelectorAll('nav button').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('nav button').forEach(x => x.classList.toggle('ativo', x === b));
  document.querySelectorAll('section.aba').forEach(s => s.classList.toggle('ativa', s.id === 'aba-' + b.dataset.aba));
  document.querySelector('main').classList.toggle('largo', b.dataset.aba === 'amostras');
}));
document.getElementById('bt-ver').addEventListener('click', () => document.querySelector('nav button[data-aba=estat]').click());
document.getElementById('bt-rest').addEventListener('click', () => { est.pesos = original.slice(); renderPesos(); aoMudar(); });
document.getElementById('bt-norm').addEventListener('click', () => {
  const soma = est.pesos.reduce((a, b) => a + b, 0); if (soma <= 0) return;
  est.pesos = est.pesos.map(p => Math.round(p / soma * 1000) / 10);
  const dif = Math.round((100 - est.pesos.reduce((a, b) => a + b, 0)) * 10) / 10;   // fecha 100,0 no maior peso
  const iMax = est.pesos.indexOf(Math.max(...est.pesos)); est.pesos[iMax] = Math.round((est.pesos[iMax] + dif) * 10) / 10;
  renderPesos(); aoMudar();
});
document.getElementById('modo').addEventListener('change', e => { est.modo = e.target.value; aoMudar(); });
document.getElementById('limiar').addEventListener('change', e => {
  est.limiar = Math.max(1, Math.min(100, Math.round(Number(e.target.value) || 30))); e.target.value = est.limiar; aoMudar();
});
document.getElementById('bt-csv').addEventListener('click', baixarCsv);
document.getElementById('bt-tex').addEventListener('click', e => {
  const t = document.getElementById('tex'); const on = t.style.display !== 'block';
  t.style.display = on ? 'block' : 'none'; e.target.textContent = on ? 'Ocultar LaTeX' : 'Mostrar LaTeX';
  if (on) t.select();
});

document.getElementById('meta').textContent = D.meta;

// observações sobre os dados e indicadores encontrados (independem dos pesos)
(function () {
  const ul = document.getElementById('notas');
  (D.notas || []).forEach(n => ul.append(el('li', {}, n)));
  document.getElementById('card-notas').style.display = (D.notas || []).length ? '' : 'none';
  const t = document.getElementById('tab-ind');
  t.append(el('thead', {}, el('tr', {}, ...['Módulo', 'Indicador', 'Pontos', 'E-mails', '% da base'].map(h => el('th', {}, h)))));
  const tb = el('tbody');
  (D.indicadores || []).forEach(x => tb.append(el('tr', {}, el('td', {}, x.modulo), el('td', {}, x.motivo),
    el('td', {}, '+' + x.pontos), el('td', {}, x.n), el('td', {}, nf(100 * x.n / D.n) + '%'))));
  t.append(tb);
})();
renderEstat();
renderPesos();
renderAmostras();
</script>
</body>
</html>
'''

if __name__ == '__main__':
    main()
