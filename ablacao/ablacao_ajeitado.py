#!/usr/bin/env python3
"""
ablacao_tabela1.py
------------------
Ablação do score da extensão TCC B a partir dos CSVs coletados, com a regra binária da Tabela 1:

    para cada indicador, FALHOU ou INCONCLUSIVO  -> o módulo recebe a pontuação MÁXIMA
                         PASSOU                  -> soma 0

Pesos e máximos da Tabela 1 (35/35/5/5/5/20; podem ser mudados no relatório). Só biblioteca padrão (Python 3.9+).
Gera um relatório HTML com modo claro/escuro, aba de pesos (recalcula na hora), aba de indicadores por amostra
e a tabela da ablação (CSV e LaTeX).

Uso (fish), na pasta dos CSVs:
    python3 ablacao_tabela1.py --pasta-csv . --saida resultado_tabela1

    Os CSVs são achados pelo nome dentro de --pasta-csv (ou informe cada um):
      --encurtadores   *encurtadores*.csv      (define as amostras: as 818)
      --gsb            *_gsb.csv               (URLs + certificados + Safe Browsing)
      --autenticacao   *autenticacao*.csv      (SPF/DKIM/DMARC; pode ser o de TODAS)
      --anexos         *anexos*.csv            (pode ser o de TODAS)

Indicadores (Tabela 1) e como cada um é classificado:
    URLs (máx. 35, peso 35%) — avaliado no host da 1ª URL do e-mail, como a extensão
      certificados   passou: válido na data da consulta
                     falhou: vencido · inconclusivo: sem certificado, erro na consulta, host é IP
      encurtadores   passou: não usa · falhou: usa encurtador (lista da extensão)
    Google Safe Browsing (máx. 40, peso 35%)
                     passou: nenhuma URL listada · falhou: alguma URL listada
    SPF (máx. 40, peso 5%)
                     passou: pass · falhou: fail/hardfail, softfail, permerror
                     inconclusivo: neutral, none, temperror, ausente
                     subitens na ablação: SoftFail · Fail/HardFail · Neutral · none/erro/ausente
    DKIM (máx. 20, peso 5%)
                     passou: pass · falhou: fail · inconclusivo: none, ausente, timeout
                     subitens: none/ausente · Fail
    DMARC (máx. 6, peso 5%)
                     passou: pass, bestguesspass · falhou: fail · inconclusivo: none, permerror, temperror, ausente
                     subitens (pela política publicada, como na Tabela 1): none · quarantine · reject · sem política
    Tirar um subitem = aquele tipo de resultado deixa de pontuar (vale 0); os demais continuam.
    Anexos (máx. 20, peso 20%)
      .pdf           passou: não tem · falhou: tem anexo PDF
      html           passou: não tem · falhou: tem anexo HTML
    Um módulo recebe o máximo se QUALQUER indicador dele (entre os selecionados) falhar ou for inconclusivo.

Sem URL no e-mail: URLs e Safe Browsing contam como "passou" (0 pontos), e o peso deles continua na soma
(diferente da extensão, que redistribui). Quando um módulo não roda, o peso vai para os demais:
    (nenhum caso nesta base: todos os módulos rodam sempre)
    SPF, DKIM, DMARC e Anexos rodam sempre (sem resultado no cabeçalho = inconclusivo).

Saídas (pasta --saida):
    relatorio.html               abra no navegador
    tabela_ablacao.csv / .tex    uma linha por módulo/indicador removido: taxa de detecção e diferença
    indicadores_por_amostra.csv  cada amostra: valor e situação (passou/falhou/inconclusivo) de cada indicador,
                                 pontos dos módulos, score e classe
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
# Tabela 1
# ==========================================================================
MODULOS = [
    {'id': 'urls',   'nome': 'URLs',                 'max': 40, 'peso': 40},
    {'id': 'sb',     'nome': 'Google Safe Browsing', 'max': 14, 'peso': 14},
    {'id': 'spf',    'nome': 'SPF',                  'max': 12, 'peso': 12},
    {'id': 'dkim',   'nome': 'DKIM',                 'max': 12, 'peso': 12},
    {'id': 'dmarc',  'nome': 'DMARC',                'max': 12,  'peso': 12},
    {'id': 'anexos', 'nome': 'Anexos',               'max': 10, 'peso': 10},
]
# Pontuação dividida por indicador. Nos módulos em que TODOS os indicadores estão aqui, cada indicador que
# falhar ou for inconclusivo soma os próprios pontos (limitado ao 'max' do módulo), em vez de dar o máximo.
# Os demais módulos seguem a regra antiga: qualquer indicador falhou/inconclusivo = máximo do módulo.
PONTOS_INDICADOR = {
    'certificado': 20,   # URLs: 20 + 20 = 40
    'encurtador':  20,
}
# indicador -> (módulo, nome mostrado)
INDICADORES = {
    'certificado':      ('urls',   'Certificado'),
    'encurtador':       ('urls',   'Encurtador'),
    'safebrowsing':     ('sb',     'Google Safe Browsing'),
    # SPF: um subitem por tipo de resultado (Pass vale 0 e não é subitem)
    'spf_softfail':     ('spf',    'SPF SoftFail'),
    'spf_fail':         ('spf',    'SPF Fail/HardFail'),
    'spf_neutral':      ('spf',    'SPF Neutral'),
    'spf_outros':       ('spf',    'SPF none/erro/ausente'),
    # DKIM
    'dkim_none':        ('dkim',   'DKIM none/ausente'),
    'dkim_fail':        ('dkim',   'DKIM Fail'),
    # DMARC: e-mails que não passaram, separados pela política publicada (como na Tabela 1)
    'dmarc_none':       ('dmarc',  'DMARC p=none'),
    'dmarc_quarantine': ('dmarc',  'DMARC p=quarantine'),
    'dmarc_reject':     ('dmarc',  'DMARC p=reject'),
    'dmarc_sem':        ('dmarc',  'DMARC sem política'),
    'pdf':              ('anexos', 'Anexo .pdf'),
    'html':             ('anexos', 'Anexo html'),
}
GRUPO = {'spf': ['spf_softfail', 'spf_fail', 'spf_neutral', 'spf_outros'], 'dkim': ['dkim_none', 'dkim_fail'],
         'dmarc': ['dmarc_none', 'dmarc_quarantine', 'dmarc_reject', 'dmarc_sem']}
IDS = list(INDICADORES)

# Linhas da tabela da ablação. sub=True: tira só um indicador de dentro do módulo.
LINHAS_TABELA = [
    ('Sem URLs', ['certificado', 'encurtador'], False),
    ('certificados', ['certificado'], True),
    ('encurtadores', ['encurtador'], True),
    ('Sem Google Safe Browsing', ['safebrowsing'], False),
    ('Sem SPF', GRUPO['spf'], False),
    ('SoftFail', ['spf_softfail'], True),
    ('Fail/HardFail', ['spf_fail'], True),
    ('Neutral', ['spf_neutral'], True),
    ('none/erro/ausente', ['spf_outros'], True),
    ('Sem DKIM', GRUPO['dkim'], False),
    ('none/ausente', ['dkim_none'], True),
    ('Fail', ['dkim_fail'], True),
    ('Sem DMARC', GRUPO['dmarc'], False),
    ('none (p=none)', ['dmarc_none'], True),
    ('quarantine (p=quarantine)', ['dmarc_quarantine'], True),
    ('reject (p=reject)', ['dmarc_reject'], True),
    ('política ausente', ['dmarc_sem'], True),
    ('Sem Anexos', ['pdf', 'html'], False),
    ('.pdf', ['pdf'], True),
    ('html', ['html'], True),
]

# classificação dos resultados de autenticação
CLASSE_AUT = {
    'spf':   {'ok': {'pass'}, 'falha': {'fail', 'hardfail', 'softfail', 'permerror'}},
    'dkim':  {'ok': {'pass'}, 'falha': {'fail'}},
    'dmarc': {'ok': {'pass', 'bestguesspass'}, 'falha': {'fail'}},
}
ROTULO_ST = {'ok': 'passou', 'falha': 'falhou', 'inc': 'inconclusivo', 'na': 'não se aplica'}
TEXTO_REGRA = ('Regra: em cada indicador da Tabela 1, falhou ou inconclusivo = o módulo recebe a pontuação máxima; '
               'passou = 0. Exceção: em URLs a pontuação é dividida (certificado 20 + encurtador 20 = 40).')
TEXTO_INCONCLUSIVO = ('Inconclusivo: SPF neutral/none/temperror/ausente; DKIM none/ausente; '
                      'DMARC none/permerror/temperror/ausente; certificado sem registro, com erro na consulta ou host IP.')


def tex_escape(s):
    s = re.sub(r'([%&#_$])', r'\\\1', str(s))
    return s.replace('Google Safe Browsing', r'\textit{Google Safe Browsing}')


def tex_num(v, c=1):
    return '--' if v is None else fmt(v, c)


def tex_sinal(v, c=1):
    if v is None:
        return '--'
    if abs(v) < 0.05:
        return fmt(0, c)
    return '+' + fmt(v, c) if v > 0 else '$-$' + fmt(-v, c)


def gerar_tex(tabela, n, limiar, modo):
    """Tabela completa e colorida (mesmo LaTeX do botão "Mostrar LaTeX" do relatório)."""
    L = [
        '% ======================================================================',
        '% Tabela da ablação — cores iguais às do relatório HTML',
        '% No preâmbulo do artigo (uma vez só):',
        '%   \\usepackage[table]{xcolor}   % se o template já carrega xcolor: \\PassOptionsToPackage{table}{xcolor} antes do \\documentclass',
        '%   \\usepackage{booktabs}',
        '%   \\usepackage{graphicx}',
        '% ======================================================================',
        r'\providecolor{refazul}{HTML}{E6EEFC}',
        r'\providecolor{negativo}{HTML}{C2412D}',
        r'\providecolor{barra}{HTML}{2F6FDE}',
        r'\providecolor{subitem}{HTML}{5B6475}',
        r'\ifdefined\unidadebarraL\else\newlength{\unidadebarraL}\fi\setlength{\unidadebarraL}{0.011cm}',
        r'\providecommand{\barra}[1]{\textcolor{barra}{\rule[0.15ex]{#1\unidadebarraL}{0.9ex}}\hspace{4pt}}',
        r'\providecommand{\difneg}[1]{\textcolor{negativo}{\textbf{$-$#1}}}',
        r'\providecommand{\tabsub}[1]{\hspace{1em}\textcolor{subitem}{\textit{#1}}}',
        '', r'\begin{table}[htb]', r'\centering',
        rf'\caption{{Ablação do \textit{{score}}: taxa de detecção ao remover cada módulo ou indicador ({n} e-mails de \textit{{phishing}}, detectado = \textit{{score}} $\geq$ {limiar}).}}',
        r'\label{tab:ablacao}', r'\resizebox{\textwidth}{!}{%', r'\begin{tabular}{lrrrrrr}', r'\toprule',
        r'\textbf{Configuração} &',
        r'\textbf{\begin{tabular}[b]{@{}r@{}}Taxa de\\detecção (\%)\end{tabular}} &',
        r'\textbf{\begin{tabular}[b]{@{}r@{}}Diferença\\(p.p.)\end{tabular}} &',
        r'\textbf{\begin{tabular}[b]{@{}r@{}}\textit{Score}\\médio\end{tabular}} &',
        r'\textbf{\begin{tabular}[b]{@{}r@{}}Dif.\\média\end{tabular}} &',
        r'\textbf{\begin{tabular}[b]{@{}r@{}}Deixaram de\\ser detectados\end{tabular}} &',
        r'\textbf{\begin{tabular}[b]{@{}r@{}}Mudaram\\de classe\end{tabular}} \\', r'\midrule']
    for k, t in enumerate(tabela):
        barra = rf'\barra{{{t["taxa"]:.1f}}}'
        if k == 0:
            L += [r'\rowcolor{refazul}',
                  rf'\textbf{{{tex_escape(t["rotulo"])}}} & {barra}\textbf{{{tex_num(t["taxa"])}}} & -- & '
                  rf'\textbf{{{tex_num(t["media"])}}} & -- & -- & -- \\']
            continue
        if not t['sub']:
            L.append(r'\midrule')
        nome = rf'\tabsub{{sem {tex_escape(t["rotulo"])}}}' if t['sub'] else tex_escape(t['rotulo'])
        dif = rf'\difneg{{{fmt(-t["dif"])}}}' if t['dif'] < -0.05 else tex_sinal(t['dif'])
        L.append(f'{nome} & {barra}{tex_num(t["taxa"])} & {dif} & {tex_num(t["media"])} & '
                 f'{tex_sinal(t["dif_media"], 2)} & {t["perdidos"]} & {t["mudaram"]} \\\\')
    modo_txt = ('peso do módulo removido mantido, com contribuição zero' if modo == 'zerar'
                else 'peso do módulo removido redistribuído entre os demais')
    L += [r'\bottomrule', r'\end{tabular}%', '}', r'\par\smallskip',
          r'{\footnotesize\raggedright Diferença em pontos percentuais em relação à referência; '
          r'\textcolor{negativo}{\textbf{negativo}} = sem o módulo, menos e-mails são detectados (o módulo contribui). '
          rf'Linhas recuadas removem só um indicador do módulo. Modo: {modo_txt}. '
          rf'{tex_escape(TEXTO_REGRA)} {tex_escape(TEXTO_INCONCLUSIVO)}\par}}',
          r'\end{table}']
    return '\n'.join(L) + '\n'


# ==========================================================================
# Utilidades
# ==========================================================================
def host_da_url(u):
    try:
        p = urllib.parse.urlsplit(u)
        h = p.hostname
    except ValueError:
        return None
    return h.lower() if h else None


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


def fmt(v, c=1):
    return '' if v is None else f'{v:.{c}f}'.replace('.', ',')


# ==========================================================================
# Classificação de cada indicador em cada e-mail
# ==========================================================================
def classificar(enc, urls_email, aut, anx, max_urls, data_ref):
    """Devolve {indicador: (situação, valor)} com situação em ok / falha / inc / na, e o nº de URLs."""
    r = {}
    validas = [x for x in urls_email if (x.get('url') or '').strip() and x.get('status') != 'ignorado'
               and host_da_url(x['url'].strip())]
    if max_urls:
        validas = validas[:max_urls]

    # URLs: certificado do host da 1ª URL
    if not validas:
        r['certificado'] = ('ok', 'sem URL')
    else:
        c = validas[0]
        st = (c.get('status') or '').strip()
        val = (c.get('validade_mais_recente') or '').strip()[:10]
        if st == 'ok':
            r['certificado'] = ('falha', 'vencido') if val and val < data_ref else ('ok', 'válido')
        elif st == 'sem certificados':
            r['certificado'] = ('inc', 'sem certificado')
        elif st.startswith('ip'):
            r['certificado'] = ('inc', 'host é IP')
        else:
            r['certificado'] = ('inc', 'erro na consulta')

    # URLs: encurtador (lista da extensão)
    if not validas and not sim(enc.get('tem_encurtador_lista_extensao', '')):
        r['encurtador'] = ('ok', 'sem URL')
    elif sim(enc.get('tem_encurtador_lista_extensao', '')):
        serv = (enc.get('servicos') or '').strip()
        r['encurtador'] = ('falha', f'sim ({serv})' if serv else 'sim')
    else:
        r['encurtador'] = ('ok', 'não')

    # Google Safe Browsing
    if not validas:
        r['safebrowsing'] = ('ok', 'sem URL')
    else:
        sts = [(x.get('gsb_status') or '').strip() for x in validas]
        tipos = sorted({t.strip() for x in validas if (x.get('gsb_status') or '').strip() == 'listada'
                        for t in (x.get('gsb_ameacas') or 'listada').split(';') if t.strip()})
        if tipos:
            r['safebrowsing'] = ('falha', 'listada (' + ', '.join(tipos) + ')')
        elif all(s == 'não listada' for s in sts):
            r['safebrowsing'] = ('ok', 'não listada')
        else:
            r['safebrowsing'] = ('inc', 'não consultada / erro')

    # SPF, DKIM, DMARC (resultado registrado pelo servidor que recebeu o e-mail).
    # A situação geral fica em vis[...] (para mostrar); nos subitens, só o do tipo de resultado do e-mail pontua,
    # os outros subitens do módulo ficam como "passou" (0).
    vis = {}
    for ind in ('spf', 'dkim', 'dmarc'):
        v = (aut.get(ind) or '').strip().lower() or 'ausente'
        cl = CLASSE_AUT[ind]
        vis[ind] = ('ok' if v in cl['ok'] else 'falha' if v in cl['falha'] else 'inc', v)
    pol = (aut.get('dmarc_politica') or '').strip().lower()
    pol = 'reject' if 'reject' in pol else 'quarantine' if 'quarantine' in pol else 'none' if pol == 'none' else ''

    v = vis['spf'][1]
    cat_spf = None if vis['spf'][0] == 'ok' else ('spf_softfail' if v == 'softfail' else 'spf_fail' if v in ('fail', 'hardfail')
                                                 else 'spf_neutral' if v == 'neutral' else 'spf_outros')
    v = vis['dkim'][1]
    cat_dkim = None if vis['dkim'][0] == 'ok' else ('dkim_fail' if v == 'fail' else 'dkim_none')
    cat_dmarc = None if vis['dmarc'][0] == 'ok' else ('dmarc_' + pol if pol else 'dmarc_sem')
    for mod, cat in (('spf', cat_spf), ('dkim', cat_dkim), ('dmarc', cat_dmarc)):
        for c in GRUPO[mod]:
            r[c] = (vis[mod][0], vis[mod][1]) if c == cat else ('ok', vis[mod][1])
    pol = pol or '—'

    # Anexos
    exts = [x.lstrip('.').lower() for x in (anx.get('extensoes_anexos') or '').split() if x.startswith('.')]
    tem_pdf = sim(anx.get('tem_pdf', '')) or 'pdf' in exts
    tem_html = sim(anx.get('tem_html_anexo', '')) or bool({'html', 'htm'} & set(exts))
    r['pdf'] = ('falha', 'sim') if tem_pdf else ('ok', 'não')
    r['html'] = ('falha', 'sim') if tem_html else ('ok', 'não')

    extra = {'n_urls': len(validas), 'dmarc_politica': pol, 'dominio': (aut.get('from_dominio') or '').strip()[:80],
             'anexos': ' '.join('.' + x for x in exts) or '—', 'vis': vis}
    return r, extra


def situacao(k, ind, extra):
    """(situação, valor) de uma coluna mostrada, ou None se a coluna não é um indicador."""
    if k in ('spf', 'dkim', 'dmarc'):
        return extra['vis'][k]
    return ind.get(k)


# ==========================================================================
# Score
# ==========================================================================
def pontos(ind, desativados):
    """Pontos de cada módulo (máximo se algum indicador ativo falhou/inconclusivo; 0 se todos passaram),
    ou None se o módulo não roda. None para o e-mail inteiro se nenhum módulo além de Anexos rodar."""
    pts = []
    for m in MODULOS:
        ativos = [i for i in IDS if INDICADORES[i][0] == m['id'] and i not in desativados]
        aplic = [i for i in ativos if ind[i][0] != 'na']
        todos = [i for i in IDS if INDICADORES[i][0] == m['id']]
        if not aplic:
            pts.append(None)
        elif all(i in PONTOS_INDICADOR for i in todos):
            # pontuação dividida: soma só os indicadores que falharam/inconclusivos
            pts.append(min(m['max'], sum(PONTOS_INDICADOR[i] for i in aplic if ind[i][0] in ('falha', 'inc'))))
        elif any(ind[i][0] in ('falha', 'inc') for i in aplic):
            pts.append(m['max'])
        else:
            pts.append(0)
    if all(p is None for m, p in zip(MODULOS, pts) if m['id'] != 'anexos'):
        return None
    return pts


def removidos(desativados):
    return [k for k, m in enumerate(MODULOS) if all(i in desativados for i in IDS if INDICADORES[i][0] == m['id'])]


def score(pts, rem, pesos, modo):
    if pts is None:
        return None
    soma = sum(pesos[k] for k, p in enumerate(pts) if p is not None) + (sum(pesos[k] for k in rem) if modo == 'zerar' else 0)
    if soma <= 0:
        return 0
    total = sum(p / MODULOS[k]['max'] * (pesos[k] / soma * 100) for k, p in enumerate(pts) if p is not None)
    return min(100, math.floor(total + 0.5))


def classe(s):
    return 'sem score' if s is None else 'baixo' if s < 30 else 'médio' if s < 70 else 'alto'


# ==========================================================================
def main():
    ap = argparse.ArgumentParser(description='Ablação com a regra da Tabela 1: falhou/inconclusivo = máximo, passou = 0.')
    ap.add_argument('--pasta-csv', help='pasta com os CSVs (acha cada um pelo nome)')
    ap.add_argument('--encurtadores'); ap.add_argument('--gsb'); ap.add_argument('--autenticacao'); ap.add_argument('--anexos')
    ap.add_argument('--saida', default='resultado_tabela1', help='pasta de saída (padrão: resultado_tabela1)')
    ap.add_argument('--max-urls', type=int, default=5, help='URLs consideradas por e-mail (padrão 5, como a extensão; 0 = todas)')
    ap.add_argument('--data-referencia', help='AAAA-MM-DD para decidir se o certificado venceu (padrão: data da consulta do GSB)')
    ap.add_argument('--modo', choices=('redistribuir', 'zerar'), default='redistribuir')
    ap.add_argument('--limiar', type=int, default=30, help='score mínimo para contar como detectado (padrão 30)')
    args = ap.parse_args()

    f_enc = Path(args.encurtadores) if args.encurtadores else achar(args.pasta_csv, ['*encurtadores*.csv'], 'encurtadores')
    f_gsb = Path(args.gsb) if args.gsb else achar(args.pasta_csv, ['*_gsb.csv', '*gsb*.csv'], 'URLs/certificados/Safe Browsing')
    f_aut = Path(args.autenticacao) if args.autenticacao else achar(args.pasta_csv, ['*autenticacao*.csv'], 'autenticação')
    f_anx = Path(args.anexos) if args.anexos else achar(args.pasta_csv, ['*anexos*.csv'], 'anexos')
    print('CSVs usados:')
    for rot, f in (('encurtadores', f_enc), ('URLs/cert/GSB', f_gsb), ('autenticação', f_aut), ('anexos', f_anx)):
        print(f'  {rot:<14} {f}')

    enc = {nome_amostra(r['arquivo']): r for r in ler_csv(f_enc)}
    amostras = sorted(enc, key=num_amostra)
    urls = defaultdict(list)
    for r in ler_csv(f_gsb):
        urls[nome_amostra(r['arquivo'])].append(r)
    aut = {nome_amostra(r['arquivo']): r for r in ler_csv(f_aut)}
    anx = {nome_amostra(r['arquivo']): r for r in ler_csv(f_anx)}
    print(f'\n{len(amostras)} amostras (de {amostras[0]} a {amostras[-1]}), definidas pelo CSV de encurtadores')
    for k, d in (('URLs/GSB', urls), ('autenticação', aut), ('anexos', anx)):
        falt = [a for a in amostras if a not in d]
        if falt:
            print(f'  ! {len(falt)} amostras sem linha no CSV de {k} (ex.: {", ".join(falt[:3])})')

    data_ref = args.data_referencia or (Counter((r.get('gsb_consultado_em') or '')[:10] for v in urls.values() for r in v
                                                if (r.get('gsb_consultado_em') or '')[:10]).most_common(1) or [('9999-12-31', 0)])[0][0]

    base = []
    for a in amostras:
        ind, extra = classificar(enc[a], urls.get(a, []), aut.get(a, {}), anx.get(a, {}), args.max_urls, data_ref)
        base.append((a, ind, extra))
    n = len(base)

    # --- ablação
    configs = [('Referência (todos os indicadores)', [], False)] + LINHAS_TABELA
    pesos = [m['peso'] for m in MODULOS]
    tabela, ref = [], None
    for rot, des, sub in configs:
        des = frozenset(des)
        rem = removidos(des)
        pts = [pontos(ind, des) for _, ind, _ in base]
        sc = [score(p, rem, pesos, args.modo) for p in pts]
        v = [s for s in sc if s is not None]
        det = sum(1 for s in v if s >= args.limiar)
        linha = {'rotulo': rot, 'sub': sub, 'rem': rem, 'pts': pts, 'scores': sc, 'det': det, 'taxa': 100 * det / n,
                 'media': statistics.mean(v) if v else None}
        ref = ref or linha
        linha['dif'] = None if linha is ref else linha['taxa'] - ref['taxa']
        linha['perdidos'] = sum(1 for a, b in zip(ref['scores'], sc)
                                if a is not None and a >= args.limiar and not (b is not None and b >= args.limiar))
        linha['mudaram'] = sum(1 for a, b in zip(ref['scores'], sc) if classe(a) != classe(b))
        linha['dif_media'] = None if linha is ref or linha['media'] is None or ref['media'] is None else linha['media'] - ref['media']
        tabela.append(linha)

    saida = Path(args.saida).expanduser()
    saida.mkdir(parents=True, exist_ok=True)
    dif = lambda v: '—' if v is None else (f'{v:+.1f}'.replace('.', ',') if abs(v) >= .05 else '0,0')

    cont_cls = Counter(classe(s) for s in ref['scores'])
    print(f'\nREGRA: falhou/inconclusivo = máximo do módulo · passou = 0   (pesos da Tabela 1, modo {args.modo})')
    print(f'Referência: alto {cont_cls["alto"]} · médio {cont_cls["médio"]} · baixo {cont_cls["baixo"]} · '
          f'sem score {cont_cls["sem score"]}')
    print(f'\nTABELA DA ABLAÇÃO ({n} e-mails, detectado = score >= {args.limiar})')
    print(f'  {"Configuração":<36}{"Detectados":>11}{"Taxa (%)":>10}{"Dif. (p.p.)":>13}{"Média":>8}')
    for t in tabela:
        nome = ('   sem ' + t['rotulo']) if t['sub'] else t['rotulo']
        print(f'  {nome:<36}{t["det"]:>11}{fmt(t["taxa"]):>10}{dif(t["dif"]):>13}{fmt(t["media"]):>8}')

    # --- CSV e LaTeX da tabela
    with open(saida / 'tabela_ablacao.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        w.writerow(['Configuração', 'Detectados', 'Taxa de detecção (%)', 'Diferença para a referência (p.p.)',
                    'Score médio', 'Deixaram de ser detectados'])
        for t in tabela:
            w.writerow([('    sem ' + t['rotulo']) if t['sub'] else t['rotulo'], t['det'], fmt(t['taxa']), dif(t['dif']),
                        fmt(t['media']), '' if t is ref else t['perdidos']])
    (saida / 'tabela_ablacao.tex').write_text(gerar_tex(tabela, n, args.limiar, args.modo), encoding='utf-8')

    # --- indicadores por amostra
    COLS = [('dominio', 'Domínio (From)'), ('n_urls', 'URLs'), ('certificado', 'Certificado'), ('encurtador', 'Encurtador'),
            ('safebrowsing', 'Google Safe Browsing'), ('spf', 'SPF'), ('dkim', 'DKIM'), ('dmarc', 'DMARC'),
            ('dmarc_politica', 'DMARC (política)'), ('pdf', 'Anexo .pdf'), ('html', 'Anexo html'), ('anexos', 'Extensões dos anexos')]
    with open(saida / 'indicadores_por_amostra.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        cab = ['Amostra']
        for k, r in COLS:
            cab += [r] + ([f'{r} (situação)'] if k in INDICADORES or k in ('spf', 'dkim', 'dmarc') else [])
        w.writerow(cab + [f'{m["nome"]} (pts)' for m in MODULOS] + ['Score', 'Classe'])
        for j, (a, ind, extra) in enumerate(base):
            lin = [a]
            for k, _ in COLS:
                st = situacao(k, ind, extra)
                if st:
                    lin += [st[1], ROTULO_ST[st[0]]]
                else:
                    lin.append(extra.get(k, ''))
            pr, s = ref['pts'][j], ref['scores'][j]
            w.writerow(lin + [('' if pr is None or pr[q] is None else pr[q]) for q in range(len(MODULOS))]
                       + ['' if s is None else s, classe(s)])

    # --- contagem por indicador e situação
    indic = []
    nome_mod = {m['id']: m['nome'] for m in MODULOS}
    max_mod = {m['id']: m['max'] for m in MODULOS}
    for k, rot_ind, mod in (('certificado', 'Certificado', 'urls'), ('encurtador', 'Encurtador', 'urls'),
                            ('safebrowsing', 'Google Safe Browsing', 'sb'), ('spf', 'SPF', 'spf'), ('dkim', 'DKIM', 'dkim'),
                            ('dmarc', 'DMARC', 'dmarc'), ('pdf', 'Anexo .pdf', 'anexos'), ('html', 'Anexo html', 'anexos')):
        sts = [situacao(k, ind, extra) for _, ind, extra in base]
        cnt = Counter(s[0] for s in sts)
        for st, rot in (('falha', 'falhou'), ('inc', 'inconclusivo'), ('ok', 'passou'), ('na', 'não se aplica')):
            if cnt[st]:
                vals = Counter(s[1].split(' (')[0] for s in sts if s[0] == st)
                exemplos = ', '.join(f'{v} {q}' for v, q in vals.most_common(4))
                indic.append({'modulo': nome_mod[mod], 'mod': mod, 'motivo': f'{rot_ind}: {rot} ({exemplos})',
                              'pontos': PONTOS_INDICADOR.get(k, max_mod[mod]) if st in ('falha', 'inc') else 0,
                              'n': cnt[st]})
    # subitens de SPF/DKIM/DMARC: quantos e-mails pontuam por cada um
    for mod in ('spf', 'dkim', 'dmarc'):
        for c in GRUPO[mod]:
            q = sum(1 for _, ind, _ in base if ind[c][0] in ('falha', 'inc'))
            if q:
                indic.append({'modulo': nome_mod[mod], 'mod': mod, 'motivo': f'subitem {INDICADORES[c][1]}: pontua',
                              'pontos': max_mod[mod], 'n': q})

    # --- relatório HTML
    sem_url = sum(1 for _, _, extra in base if extra['n_urls'] == 0)
    notas = [
        f'{n} amostras (de {amostras[0]} a {amostras[-1]}). Fonte: {f_enc.name}, {f_gsb.name}, {f_aut.name}, {f_anx.name}.',
        TEXTO_REGRA + ' Um módulo recebe o máximo se qualquer indicador dele falhar ou for inconclusivo.',
        TEXTO_INCONCLUSIVO,
        f'URLs e Google Safe Browsing usam as {args.max_urls or "todas as"} primeiras URLs de cada e-mail (como a extensão); o '
        f'certificado avaliado é o do host da 1ª URL, vencido em {data_ref} (data da consulta).',
        f'{sem_url} e-mails sem nenhuma URL: neles URLs e Safe Browsing contam como "passou" (0 pontos) e o peso deles continua na soma.',
        f'Pesos e máximos da Tabela 1 (somam {sum(m["peso"] for m in MODULOS)}%; cada peso é dividido pela soma). '
        'Detecção = score ≥ limiar.',
        'Consultas (certificados, Safe Browsing) feitas depois do envio dos e-mails; base só com phishing: mede a '
        'taxa de detecção, não a de falsos positivos.',
    ]
    st_js = {'ok': 'ok', 'falha': 'falha', 'inc': 'inc', 'na': 'na'}
    dados = {
        'n': n, 'modo': args.modo, 'modulos': MODULOS,
        'configs': [{'rotulo': t['rotulo'], 'sub': t['sub'], 'removidos': t['rem'], 'emails': t['pts']} for t in tabela],
        'assinatura': f't1|{n}|' + ','.join(f"{m['id']}={m['peso']}" for m in MODULOS),
        'meta': f'{n} e-mails ({amostras[0]} a {amostras[-1]}) · regra: falhou/inconclusivo = máximo, passou = 0 · '
                f'gerado em {datetime.now().strftime("%d/%m/%Y %H:%M")} · pesos da Tabela 1',
        'notas': notas, 'indicadores': indic,
        'notaTex': tex_escape(TEXTO_REGRA) + ' ' + tex_escape(TEXTO_INCONCLUSIVO),
        'amostras': [{'a': a, **{k: (situacao(k, ind, extra) or (None, extra.get(k, '')))[1] for k, _ in COLS},
                      '_st': {k: st_js[situacao(k, ind, extra)[0]] for k, _ in COLS if situacao(k, ind, extra)}}
                     for a, ind, extra in base],
        # colunas mostradas na aba "Indicadores por amostra" (a política DMARC continua só no CSV indicadores_por_amostra.csv)
        'colunas': [{'id': k, 'rotulo': r} for k, r in COLS if k not in ('dmarc_politica',)],
    }
    js = json.dumps(dados, ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/')
    html = RELATORIO_HTML.replace('__DADOS__', js).replace(
        "const est = { pesos: original.slice(), modo: D.modo, limiar: 30 };",
        f"const est = {{ pesos: original.slice(), modo: D.modo, limiar: {args.limiar} }};")
    (saida / 'relatorio.html').write_text(html, encoding='utf-8')

    print(f'\nArquivos em {saida.resolve()}:')
    print('  relatorio.html (abra no navegador) · tabela_ablacao.csv/.tex · indicadores_por_amostra.csv')


RELATORIO_HTML = r'''<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TCC B · Ablação (regra da Tabela 1)</title>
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
  #tab-am td, #tab-am th { text-align: left; padding: 5px 8px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  #tab-am.fixo { table-layout: fixed; }
  #tab-am th .grip { position: absolute; top: 0; right: 0; bottom: 0; width: 7px; cursor: col-resize;
                     border-right: 2px solid transparent; }
  #tab-am th .grip:hover, #tab-am th .grip.ativo { border-right-color: var(--acento); }
  body.redimensionando, body.redimensionando * { cursor: col-resize !important; user-select: none !important; }
  main.largo { max-width: none; padding-left: 24px; padding-right: 24px; }
  #tab-am td.n { text-align: right; }
  .v-ruim { color: var(--ruim); font-weight: 600; } .v-bom { color: var(--bom); } .v-neutro { color: var(--sub); }
  .v-inc { color: #b86e00; font-weight: 600; } :root[data-tema=escuro] .v-inc { color: #ffb454; }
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
        <p>Cada linha recalcula o <i>score</i> dos e-mails <b>sem</b> o módulo indicado (as linhas recuadas tiram só um
          indicador de dentro do módulo) e compara com a <b>Referência</b>, que usa todos os módulos.</p>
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
        (aba "Pesos dos módulos"). Clique no título de uma coluna para ordenar. Arraste a borda direita do título para estreitar ou alargar a coluna
        (duplo clique na borda volta à largura automática); o texto cortado aparece inteiro ao passar o mouse.</p>
      <div class="filtros">
        <input type="search" id="busca" placeholder="Buscar amostra, domínio ou valor (ex.: sample-19, fail, t.co)">
        <select id="filtro-classe">
          <option value="">Todas as classes</option><option value="alto">Risco alto</option>
          <option value="medio">Risco médio</option><option value="baixo">Risco baixo</option><option value="sem">Sem score</option>
        </select>
        <button class="bt" id="bt-csv-am">Baixar CSV</button>
        <button class="bt" id="bt-larg-am" title="Volta todas as colunas à largura automática">Restaurar larguras</button>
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
        quando todos os módulos rodam. O máximo de pontos de cada módulo acompanha o peso (peso 18 = máx. 18 pts), e os
        pontos das outras abas são reescalados na mesma proporção.</p>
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
const MAX = D.modulos.map(m => m.max);   // máximos originais (os pontos de D estão nessa escala)
// O máximo de cada módulo acompanha o peso: peso 18 -> máx. 18 pts. Os pontos mostrados são reescalados
// (pontos / máx. original x peso). O score não muda com isso: ele já usa pontos ÷ máximo x peso.
const maxAtual = i => est.pesos[i];
const ptsAtual = (i, p) => p === null || p === undefined ? null : p / MAX[i] * est.pesos[i];
const fp = v => v === null ? '—' : (Math.abs(v - Math.round(v)) < 1e-9 ? String(Math.round(v)) : nf(v, 1));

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
    `Cada linha remove um módulo (ou, recuado, um indicador dentro do módulo) e mantém todos os demais. ` +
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
      exe++; if (p[i] > 0) comp++; somaP += ptsAtual(i, p[i]);
      let s = 0; p.forEach((x, j) => { if (x !== null) s += est.pesos[j]; });
      if (s > 0) somaC += p[i] / MAX[i] * (est.pesos[i] / s * 100);
    });
    tmb.append(el('tr', {}, el('td', {}, m.nome), el('td', {}, fp(maxAtual(i))), el('td', {}, nf(est.pesos[i]) + '%'),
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

// LaTeX completo e colorido (mesmas cores do relatório). D.notaTex vem do Python (regra e "inconclusivo").
const TEX_PREAMBULO = [
  '% ======================================================================',
  '% Tabela da ablação — gerada pelo relatório (cores iguais às do HTML)',
  '% No preâmbulo do artigo (uma vez só):',
  '%   \\usepackage[table]{xcolor}   % se o template já carrega xcolor: \\PassOptionsToPackage{table}{xcolor} antes do \\documentclass',
  '%   \\usepackage{booktabs}',
  '%   \\usepackage{graphicx}',
  '% ======================================================================',
  '\\providecolor{refazul}{HTML}{E6EEFC}',
  '\\providecolor{negativo}{HTML}{C2412D}',
  '\\providecolor{barra}{HTML}{2F6FDE}',
  '\\providecolor{subitem}{HTML}{5B6475}',
  '\\ifdefined\\unidadebarraL\\else\\newlength{\\unidadebarraL}\\fi\\setlength{\\unidadebarraL}{0.011cm}',
  '\\providecommand{\\barra}[1]{\\textcolor{barra}{\\rule[0.15ex]{#1\\unidadebarraL}{0.9ex}}\\hspace{4pt}}',
  '\\providecommand{\\difneg}[1]{\\textcolor{negativo}{\\textbf{$-$#1}}}',
  '\\providecommand{\\tabsub}[1]{\\hspace{1em}\\textcolor{subitem}{\\textit{#1}}}'];

function texNum(v, c = 1) { return v === null || v === undefined ? '--' : nf(v, c); }
function texSinal(v, c = 1) {
  if (v === null || v === undefined) return '--';
  if (Math.abs(v) < 0.05) return nf(0, c);
  return v > 0 ? '+' + nf(v, c) : '$-$' + nf(-v, c);
}
function texTexto(s) {
  return String(s).replace(/\\/g, '\\textbackslash{}').replace(/([%&#_$])/g, '\\$1')
    .replace(/Google Safe Browsing/g, '\\textit{Google Safe Browsing}');
}

function atualizarTex() {
  const res = window._ultimo;
  const L = TEX_PREAMBULO.slice();
  L.push('', '\\begin{table}[htb]', '\\centering',
    `\\caption{Ablação do \\textit{score}: taxa de detecção ao remover cada módulo ou indicador (${D.n} e-mails de \\textit{phishing}, detectado = \\textit{score} $\\geq$ ${est.limiar}).}`,
    '\\label{tab:ablacao}', '\\resizebox{\\textwidth}{!}{%', '\\begin{tabular}{lrrrrrr}', '\\toprule',
    '\\textbf{Configuração} &',
    '\\textbf{\\begin{tabular}[b]{@{}r@{}}Taxa de\\\\detecção (\\%)\\end{tabular}} &',
    '\\textbf{\\begin{tabular}[b]{@{}r@{}}Diferença\\\\(p.p.)\\end{tabular}} &',
    '\\textbf{\\begin{tabular}[b]{@{}r@{}}\\textit{Score}\\\\médio\\end{tabular}} &',
    '\\textbf{\\begin{tabular}[b]{@{}r@{}}Dif.\\\\média\\end{tabular}} &',
    '\\textbf{\\begin{tabular}[b]{@{}r@{}}Deixaram de\\\\ser detectados\\end{tabular}} &',
    '\\textbf{\\begin{tabular}[b]{@{}r@{}}Mudaram\\\\de classe\\end{tabular}} \\\\', '\\midrule');
  res.forEach((r, i) => {
    const barra = `\\barra{${r.taxa.toFixed(1)}}`;
    if (i === 0) {
      L.push('\\rowcolor{refazul}',
        `\\textbf{${texTexto(r.c.rotulo)}} & ${barra}\\textbf{${texNum(r.taxa)}} & -- & \\textbf{${texNum(r.media)}} & -- & -- & -- \\\\`);
      return;
    }
    if (!r.c.sub) L.push('\\midrule');
    const nome = r.c.sub ? `\\tabsub{sem ${texTexto(r.c.rotulo)}}` : texTexto(r.c.rotulo);
    const dif = r.dif < -0.05 ? `\\difneg{${nf(-r.dif)}}` : texSinal(r.dif);
    L.push(`${nome} & ${barra}${texNum(r.taxa)} & ${dif} & ${texNum(r.media)} & ${texSinal(r.difMedia, 2)} & ${r.perdidos} & ${r.mudaram} \\\\`);
  });
  const pers = !pesosSaoOriginais() ? ' Pesos usados: ' + D.modulos.map((m, i) => `${texTexto(m.nome)} ${nf(est.pesos[i])}\\%`).join(', ') + '.' : '';
  L.push('\\bottomrule', '\\end{tabular}%', '}', '\\par\\smallskip',
    `{\\footnotesize\\raggedright Diferença em pontos percentuais em relação à referência; \\textcolor{negativo}{\\textbf{negativo}} = sem o módulo, menos e-mails são detectados (o módulo contribui). Linhas recuadas removem só um indicador do módulo. Modo: ${est.modo === 'zerar' ? 'peso do módulo removido mantido, com contribuição zero' : 'peso do módulo removido redistribuído entre os demais'}.${pers} ${D.notaTex || ''}\\par}`,
    '\\end{table}');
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
      el('div', { class: 'nome' }, el('b', {}, m.nome), el('span', { id: 'max-' + i }, '')),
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
  D.modulos.forEach((m, i) => {
    document.getElementById('max-' + i).textContent = `máx. ${fp(maxAtual(i))} pts · original ${nf(original[i])}% (máx. ${m.max})`;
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
const BONS = new Set(['pass', 'válido', 'bestguesspass', 'reject', 'quarantine', 'publicada', 'publicado', '-all', '~all']);
// "não" (não usa encurtador / não tem anexo) e "não listada" (Safe Browsing) ficam em cinza: ausência do indicador
const CINZAS = new Set(['não', 'não listada']);
function tom(col, v, r) {
  const x = String(v).toLowerCase();
  if (CINZAS.has(x)) return 'v-neutro';
  const st = r && r._st && r._st[col];
  if (st) return st === 'falha' ? 'v-ruim' : st === 'inc' ? 'v-inc' : st === 'ok' ? 'v-bom' : 'v-neutro';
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
    : k.startsWith('pts') ? (r.pts && r.pts[+k.slice(3)] !== null ? ptsAtual(+k.slice(3), r.pts[+k.slice(3)]) : -1) : r[k];
  L.sort((x, y) => { const a = val(x, am.ordem), b = val(y, am.ordem);
    return (typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), 'pt')) * am.dir; });

  const cols = [{ id: 'a', rotulo: 'Amostra' }, ...D.colunas,
    ...D.modulos.map((m, j) => ({ id: 'pts' + j, rotulo: m.nome + ' (pts)' })),
    { id: 'score', rotulo: 'Score' }, { id: 'classe', rotulo: 'Classe' }];
  t.replaceChildren();
  const cg = el('colgroup');
  const colEls = {};
  cols.forEach(c => { colEls[c.id] = el('col'); cg.append(colEls[c.id]); });
  t.append(cg);
  const hr = el('tr');
  const thEls = {};
  cols.forEach(c => {
    const th = el('th', { title: c.rotulo }, c.rotulo + (am.ordem === c.id ? (am.dir > 0 ? ' ▲' : ' ▼') : ''));
    th.addEventListener('click', () => { am.dir = am.ordem === c.id ? -am.dir : (num(c.id) ? -1 : 1); am.ordem = c.id; renderAmostras(); });
    const grip = el('span', { class: 'grip', title: 'Arraste para mudar a largura · duplo clique: automática' });
    grip.addEventListener('click', e => e.stopPropagation());
    grip.addEventListener('dblclick', e => { e.stopPropagation(); delete larg[c.id]; gravarLarg(); renderAmostras(); });
    grip.addEventListener('mousedown', e => iniciarRedim(e, c.id, th, grip));
    th.append(grip);
    thEls[c.id] = th;
    hr.append(th);
  });
  t.append(el('thead', {}, hr));
  const tb = el('tbody');
  const frag = document.createDocumentFragment();
  L.forEach(r => {
    const tr = el('tr');
    tr.append(el('td', {}, r.a));
    D.colunas.forEach(c => tr.append(el('td', { class: (c.id === 'n_urls' ? 'n ' : '') + tom(c.id, r[c.id], r), title: r[c.id] }, r[c.id])));
    D.modulos.forEach((m, j) => tr.append(el('td', { class: 'n' }, !r.pts || r.pts[j] === null ? '—' : fp(ptsAtual(j, r.pts[j])))));
    tr.append(el('td', { class: 'n' }, r.score === null ? '—' : r.score));
    tr.append(el('td', {}, el('span', { class: 'cls cls-' + r.classe }, ROT_CLS[r.classe])));
    frag.append(tr);
  });
  tb.append(frag); t.append(tb);
  document.getElementById('cont-am').textContent = `${L.length} de ${D.amostras.length} amostras`;
  window._amostrasVisiveis = { cols, L };
  aplicarLarguras(t, cols, colEls, thEls);
}

// ---------------------------------------------------------------- larguras das colunas (aba amostras)
const CHAVE_LARG = 'tccb_relatorio_larguras_v1';
let larg = {};
try { larg = JSON.parse(localStorage.getItem(CHAVE_LARG) || '{}') || {}; } catch (e) { larg = {}; }
function gravarLarg() { try { localStorage.setItem(CHAVE_LARG, JSON.stringify(larg)); } catch (e) { /* ignora */ } }

// Mede as colunas sem largura definida (layout automático) e depois fixa todas, para poder redimensionar.
function aplicarLarguras(t, cols, colEls, thEls) {
  if (!t.offsetParent) { t.classList.remove('fixo'); t.style.width = ''; return; }   // aba escondida: mede depois
  t.classList.remove('fixo'); t.style.width = '';
  cols.forEach(c => { colEls[c.id].style.width = larg[c.id] ? larg[c.id] + 'px' : ''; });
  const medidas = {};
  cols.forEach(c => { medidas[c.id] = larg[c.id] || Math.ceil(thEls[c.id].getBoundingClientRect().width); });
  cols.forEach(c => { colEls[c.id].style.width = medidas[c.id] + 'px'; });
  t.style.width = cols.reduce((s, c) => s + medidas[c.id], 0) + 'px';
  t.classList.add('fixo');
  t._medidas = medidas; t._cols = cols; t._colEls = colEls;
}

function iniciarRedim(e, id, th, grip) {
  if (e.button !== 0) return;
  e.preventDefault(); e.stopPropagation();
  const t = document.getElementById('tab-am');
  const x0 = e.clientX, w0 = th.getBoundingClientRect().width;
  grip.classList.add('ativo'); document.body.classList.add('redimensionando');
  const mover = ev => {
    const w = Math.max(28, Math.round(w0 + ev.clientX - x0));
    larg[id] = w;
    if (t._colEls) {
      t._medidas[id] = w; t._colEls[id].style.width = w + 'px';
      t.style.width = t._cols.reduce((s, c) => s + t._medidas[c.id], 0) + 'px';
    }
  };
  const soltar = () => {
    document.removeEventListener('mousemove', mover); document.removeEventListener('mouseup', soltar);
    grip.classList.remove('ativo'); document.body.classList.remove('redimensionando');
    gravarLarg();
  };
  document.addEventListener('mousemove', mover); document.addEventListener('mouseup', soltar);
}

function baixarCsvAmostras() {
  const { cols, L } = window._amostrasVisiveis;
  const linhas = [cols.map(c => c.rotulo)];
  L.forEach(r => linhas.push(cols.map(c => c.id === 'a' ? r.a : c.id === 'score' ? (r.score ?? '') : c.id === 'classe' ? ROT_CLS[r.classe]
    : c.id.startsWith('pts') ? (r.pts && r.pts[+c.id.slice(3)] !== null ? fp(ptsAtual(+c.id.slice(3), r.pts[+c.id.slice(3)])) : '') : r[c.id])));
  const csv = '\ufeff' + linhas.map(l => l.map(x => `"${String(x).replace(/"/g, '""')}"`).join(';')).join('\n');
  const a = el('a', { href: URL.createObjectURL(new Blob([csv], { type: 'text/csv' })), download: 'indicadores_por_amostra.csv' });
  document.body.append(a); a.click(); a.remove();
}
document.getElementById('busca').addEventListener('input', renderAmostras);
document.getElementById('filtro-classe').addEventListener('change', renderAmostras);
document.getElementById('bt-csv-am').addEventListener('click', baixarCsvAmostras);
document.getElementById('bt-larg-am').addEventListener('click', () => { larg = {}; gravarLarg(); renderAmostras(); });

function aoMudar() { gravar(); renderEstat(); renderIndicadores(); atualizarSoma(); renderAmostras(); }

// ---------------------------------------------------------------- eventos
document.querySelectorAll('nav button').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('nav button').forEach(x => x.classList.toggle('ativo', x === b));
  document.querySelectorAll('section.aba').forEach(s => s.classList.toggle('ativa', s.id === 'aba-' + b.dataset.aba));
  document.querySelector('main').classList.toggle('largo', b.dataset.aba === 'amostras');
  if (b.dataset.aba === 'amostras') renderAmostras();   // mede as colunas agora que a tabela está visível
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
})();
function renderIndicadores() {
  const t = document.getElementById('tab-ind'); t.replaceChildren();
  t.append(el('thead', {}, el('tr', {}, ...['Módulo', 'Indicador', 'Pontos', 'E-mails', '% da base'].map(h => el('th', {}, h)))));
  const tb = el('tbody');
  (D.indicadores || []).forEach(x => {
    const i = D.modulos.findIndex(m => m.id === x.mod);
    const pts = i < 0 ? x.pontos : ptsAtual(i, x.pontos);
    tb.append(el('tr', {}, el('td', {}, x.modulo), el('td', {}, x.motivo),
      el('td', {}, '+' + fp(pts)), el('td', {}, x.n), el('td', {}, nf(100 * x.n / D.n) + '%')));
  });
  t.append(tb);
}
renderEstat();
renderPesos();
renderIndicadores();
renderAmostras();
</script>
</body>
</html>
'''

if __name__ == '__main__':
    main()