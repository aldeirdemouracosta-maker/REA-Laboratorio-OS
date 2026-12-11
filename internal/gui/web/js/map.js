// UI map: every interactive component, its element, and the events it emits
// mapped to named actions (see actions.js). This file is pure data: a visual
// editor can restyle css/ and move markup freely as long as the ids below exist
// and each action name resolves. `tests` in gui_test.go enforce both.
//
//   el      CSS selector of the component in index.html
//   events  DOM event -> action name (delegated actions read data-* attributes)
//   role    ARIA role / purpose;  states  the states the component can show
export const COMPONENTS = {
  skipLink:     { el: '.skip-link', role: 'link', events: {}, states: ['focus'] },
  langSelect:   { el: '#lang', role: 'combobox', events: { change: 'setLanguage' }, states: ['focus'] },
  bellButton:   { el: '#bell', role: 'button', events: { click: 'toggleNotices' }, states: ['focus', 'expanded'] },
  noticeList:   { el: '#noticeList', role: 'group', events: { click: 'dismissNotice' }, delegate: 'button[data-id]', states: [] },
  restoreNotices: { el: '#restore', role: 'button', events: { click: 'restoreNotices' }, states: ['focus'] },
  dropZone:     { el: '#drop', role: 'button', events: { click: 'openFilePicker', dragenter: 'dragOver', dragover: 'dragOver', dragleave: 'dragLeave', drop: 'dropFile' }, states: ['focus', 'over'] },
  fileInput:    { el: '#file', role: 'file-input', events: { change: 'chooseFile' }, states: [] },
  sampleList:   { el: '#samples', role: 'list', events: { click: 'pickSample' }, delegate: 'button[data-path]', states: ['current'] },
  refreshButton: { el: '#refresh', role: 'button', events: { click: 'refreshSamples' }, states: ['focus'] },
  tabList:      { el: '#tabs', role: 'tablist', events: { click: 'selectTab', keydown: 'tabKeys' }, delegate: '[role=tab]', states: ['selected'] },
  urlForm:      { el: '#urlForm', role: 'form', events: { submit: 'checkUrl' }, states: [] },
  urlFetchButton: { el: '#urlFetch', role: 'button', variant: 'danger', events: { click: 'fetchUrl' }, states: ['focus', 'disabled'] },
  urlResult:    { el: '#urlOut', role: 'group', events: { click: 'analyzeQuarantined' }, delegate: 'button[data-path]', states: [] },
  chatForm:     { el: '#chatForm', role: 'form', events: { submit: 'sendChat' }, states: [] },
  exportButton: { el: '#exportBtn', role: 'button', events: { click: 'exportReport' }, states: ['focus', 'disabled'] },
  ghidraButton: { el: '#runGhidra', role: 'button', events: { click: 'runGhidra' }, states: ['focus', 'disabled'] },
};
// Elements the code writes into (outputs only, no events).
export const OUTPUTS = ['#bubble', '#mole', '#sel', '#resumo', '#detalhes', '#strings', '#log', '#bellN', '#noticePanel', '#llmBadge', '#exportFmt', '#urlText', '#chatText', '#allowGhidra'];
