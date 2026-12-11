# Interface gráfica: arquitetura em camadas

A GUI é HTML, CSS e JS puros, sem frameworks nem dependências, servida com CSP estrita
(`script-src 'self'; style-src 'self'`). Nada de script ou estilo inline.

```
internal/gui/web/
  index.html        marcação semântica (landmarks, ARIA, data-i para i18n)
  css/
    tokens.css      TODOS os valores brutos (cores, espaços, tipografia, foco, mascote)
    base.css        reset, foco, utilitários, tabelas
    components.css  .btn (--ghost --danger --quiet), .field, .card, .tab, .notice, .finding ...
    layout.css      header, grade principal, breakpoints (900px e 600px)
    mascot.css      topeira engenheira (estados idle/working/alert/happy)
  js/
    i18n.js         dicionário EN (a chave é o texto em português) e t()
    dom.js          helpers de DOM (textContent, nunca innerHTML)
    api.js          camada de rede (same-origin, X-REA em todo POST)
    views.js        APRESENTAÇÃO: dados -> nós DOM, sem listeners
    actions.js      FUNÇÃO: ações nomeadas (event, element)
    map.js          MAPA: componente -> elemento -> evento -> ação
    main.js         liga o mapa às ações
```

## Camada visual x funcional
- **Visual** (`css/`, `index.html`, `views.js`): pode ser refeita por um editor visual sem tocar
  no comportamento. Botões gerados em `views.js` carregam `data-*` (ex.: `data-path`, `data-id`).
- **Funcional** (`actions.js`, `api.js`): não conhece classes CSS nem layout.
- **Contrato** (`map.js`): lista cada componente (`el`), seus eventos e a ação correspondente.
  `TestUIMapAndAssets` (Go) falha se um id do mapa sumir do HTML, se uma ação não existir ou se
  surgir script/estilo inline, `innerHTML` ou recurso externo.

## Como um editor visual (ex.: Penpot) se integra
1. Exporte os tokens para `css/tokens.css` (só variáveis `--c-*`, `--s-*`, `--r-*`, `--fs-*`).
2. Reorganize a marcação mantendo os `id`/`data-*` do `map.js`.
3. Novos controles: adicione o elemento, uma entrada em `COMPONENTS` e a ação em `actions.js`.

## Componentes e estados
| Componente | Variantes | Estados |
|---|---|---|
| `.btn` | padrão, `--ghost`, `--danger` (ações que acessam a internet), `--quiet`, `--small` | hover, `:focus-visible`, `:disabled`/`aria-disabled` |
| `.tab` | , | `aria-selected`, setas/Home/End (roving tabindex) |
| `.sample` | , | `aria-current` |
| `.finding` | `--info` `--medium` `--high` | , |
| `.callout` | `--danger` (hash mudou durante a análise) | `role=alert` |
| `.notice` | `--warn` | dispensar devolve o foco ao sino |

## Acessibilidade
Link "pular para o conteúdo", landmarks (`header`, `main`, `aside`, `section`), abas ARIA,
lista de amostras e área de soltar como `<button>` reais, `aria-live` no balão da topeira e no
chat, foco visível de alto contraste, `prefers-reduced-motion`, `prefers-contrast` e
`forced-colors`.
