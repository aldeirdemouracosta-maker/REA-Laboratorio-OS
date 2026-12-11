'use strict';
// Portuguese is the source language; keys are the Portuguese strings.
// {0}, {1}… are placeholders. Unknown keys fall back to the Portuguese text.
const EN = {
  'Ir para o conteúdo': 'Skip to content', 'Topeira engenheira': 'Engineer mole', 'Seções': 'Sections', 'Análise': 'Analysis',
  'Pronta pra escavar! Escolha uma amostra.': 'Ready to dig! Pick a sample.',
  'Engenharia reversa portátil · somente leitura': 'Portable reverse engineering · read-only',
  'Avisos': 'Notices',
  'somente leitura': 'read-only',
  'IA: verificando…': 'AI: checking…',
  'Avisos do sistema': 'System notices',
  'Mostrar avisos dispensados': 'Show dismissed notices',
  'Solte um arquivo aqui': 'Drop a file here',
  '(será copiado, o original não muda)': '(it will be copied; the original is untouched)',
  'Amostras': 'Samples',
  'Atualizar lista': 'Refresh list',
  'Nenhuma amostra selecionada': 'No sample selected',
  'Resumo': 'Summary', 'Detalhes': 'Details', 'Link': 'Link', 'Chat REA': 'REA Chat',
  'https://… (aceita hxxp://exemplo[.]com)': 'https://… (accepts hxxp://example[.]com)',
  'Verificar (offline)': 'Check (offline)',
  'Baixar e analisar': 'Download and analyze',
  'A verificação offline não acessa a internet. “Baixar e analisar” guarda o arquivo numa quarentena somente leitura, nunca executa nada e exige rede liberada (rea-net on).':
    'The offline check does not touch the internet. “Download and analyze” stores the file in a read-only quarantine, never executes anything and needs the network enabled (rea-net on).',
  'Pergunte algo sobre a amostra…': 'Ask something about the sample…',
  'permitir Ghidra': 'allow Ghidra',
  'Enviar': 'Send',
  'Formato do relatório': 'Report format',
  'Exportar relatório': 'Export report',
  'Ghidra (lento)': 'Ghidra (slow)',
  'Nenhuma amostra ainda.': 'No samples yet.',
  'Não consegui listar: {0}': 'Could not list samples: {0}',
  'Guardando uma cópia da amostra…': 'Saving a copy of the sample…',
  'Falha no envio: {0}': 'Upload failed: {0}',
  'Escavando {0}…': 'Digging into {0}…',
  'Erro: {0}': 'Error: {0}',
  'Atenção: o hash mudou durante a análise!': 'Warning: the hash changed during analysis!',
  '{0} ponto(s) de atenção encontrado(s).': '{0} point(s) of concern found.',
  'Pronto! Nada de preocupante à primeira vista.': 'Done! Nothing worrying at first glance.',
  'Arquivo': 'File', 'Nome': 'Name', 'Tamanho': 'Size', 'Tipo': 'Type', 'Categoria': 'Category',
  'Hashes': 'Hashes',
  'Entropia {0} / 8': 'Entropy {0} / 8',
  'Muito alta: possível pacote/criptografia.': 'Very high: possibly packed/encrypted.',
  'Muito baixa: preenchimento.': 'Very low: padding.',
  'Faixa normal.': 'Normal range.',
  'Integridade': 'Integrity', 'Somente leitura': 'Read-only', 'Hash reverificado': 'Hash re-verified',
  'Achados': 'Findings', 'Nenhum achado.': 'No findings.',
  'Binário {0}': 'Binary {0}',
  'Arquitetura': 'Architecture', 'Símbolos': 'Symbols', 'Bibliotecas': 'Libraries',
  'Seção': 'Section', 'Endereço': 'Address',
  'Contêiner {0}': 'Container {0}',
  'Entradas': 'Entries', 'Descompactado': 'Uncompressed',
  'Pacote': 'Package', 'Assinaturas': 'Signatures', 'Permissões': 'Permissions',
  'Entrada': 'Entry', 'Método': 'Method',
  'Volume': 'Volume', 'Sistema': 'System', 'Criada': 'Created', 'nenhum': 'none',
  'Partições': 'Partitions', 'Esquema': 'Scheme', 'Nome': 'Name', 'Setores': 'Sectors',
  'Alta entropia': 'High entropy', 'Início': 'Start', 'Fim': 'End', 'Entropia': 'Entropy',
  'Nome ': 'Name',
  'Sem estrutura adicional para este tipo.': 'No additional structure for this type.',
  '{0} strings; mostrando {1}': '{0} strings; showing {1}',
  'Rodar o Ghidra pode levar vários minutos. Continuar?': 'Running Ghidra can take several minutes. Continue?',
  'Ghidra desmontando o binário…': 'Ghidra is taking the binary apart…',
  'Ghidra: {0} funções': 'Ghidra: {0} functions',
  'Função': 'Function',
  'Ghidra terminou! Veja na aba Detalhes.': 'Ghidra finished! See the Details tab.',
  'Ghidra: {0}': 'Ghidra: {0}',
  'Escolha uma amostra primeiro.': 'Pick a sample first.',
  'Pensando…': 'Thinking…',
  'ferramenta: {0}': 'tool: {0}',
  'Respondi! Quer saber mais?': 'Answered! Want to know more?',
  '[erro] {0}': '[error] {0}',
  'O chat falhou.': 'The chat failed.',
  'URL (inofensiva)': 'URL (defanged)',
  'Redirecionamentos': 'Redirects', 'Destino': 'Target',
  'Final': 'Final', 'Tipo declarado': 'Declared type', 'Nome sugerido': 'Suggested name', 'Quarentena': 'Quarantine',
  'Assunto': 'Subject', 'Emissor': 'Issuer', 'Dias restantes': 'Days left', 'Versão': 'Version',
  'Página (estático)': 'Page (static)', 'Título': 'Title', 'Formulários': 'Forms',
  '{0} ({1} com senha)': '{0} ({1} with password)',
  'Iframes': 'Iframes',
  'Analisar o arquivo baixado': 'Analyze the downloaded file',
  '{0} achado(s) grave(s) neste link.': '{0} serious finding(s) on this link.',
  'Link verificado.': 'Link checked.',
  'Baixar este link para a quarentena? Isso acessa a internet.': 'Download this link into quarantine? This accesses the internet.',
  'Baixando com cuidado…': 'Downloading carefully…',
  'Examinando o endereço…': 'Examining the address…',
  'Não deu: {0}': 'Failed: {0}',
  'Dispensar': 'Dismiss',
  'Tudo em ordem.': 'All good.',
  'Você tem {0} aviso(s). Dê uma olhada!': 'You have {0} notice(s). Take a look!',
  'IA: {0}': 'AI: {0}',
  'IA: nenhuma local': 'AI: none local',
  'IA: indisponível': 'AI: unavailable',
};
const LANG = (() => {
  const saved = localStorage.getItem('rea.lang');
  if (saved === 'en' || saved === 'pt') return saved;
  return (navigator.language || '').toLowerCase().startsWith('en') ? 'en' : 'pt';
})();
function t(key, ...args) {
  let s = (LANG === 'en' && EN[key]) || key;
  args.forEach((a, i) => { s = s.split('{' + i + '}').join(String(a)); });
  return s;
}
// Static markup: elements keep their Portuguese text in data-i; attributes in data-i-<attr>.
function applyStatic() {
  document.documentElement.lang = LANG === 'en' ? 'en' : 'pt-BR';
  document.querySelectorAll('[data-i]').forEach((e) => { e.textContent = t(e.dataset.i); });
  document.querySelectorAll('[data-i-placeholder]').forEach((e) => e.setAttribute('placeholder', t(e.dataset.iPlaceholder)));
  document.querySelectorAll('[data-i-aria-label]').forEach((e) => e.setAttribute('aria-label', t(e.dataset.iAriaLabel)));
}
