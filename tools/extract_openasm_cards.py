from pathlib import Path

source = Path('core/local_api_bridge.py').read_text(encoding='utf-8')
start = source.index('                    nubl_panel_script = """')
start = source.index('<script>', start) + len('<script>')
end = source.index('</script>', start)
script = source[start:end].strip()
script = script.replace(
    "const token = () => document.querySelector('meta[name=\"nubl-api-token\"]')?.content || '';",
    "const token = () => window.__NUBL_LOCAL_API__?.token || document.querySelector('meta[name=\"nubl-api-token\"]')?.content || '';\n  const apiBase = () => (window.__NUBL_LOCAL_API__?.url || '').replace(/\\/$/, '');",
)
script = script.replace(
    "fetch(path, { ...options, headers, credentials: 'omit' })",
    "fetch(apiBase() + path, { ...options, headers, credentials: 'omit' })",
)
Path('ui_web/openasm-cards.js').write_text(script + '\n', encoding='utf-8')
print(f'wrote ui_web/openasm-cards.js ({len(script)} chars)')
