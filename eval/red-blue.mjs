// NOTE: the action-layer policy module (guardia) is private and not published; the recorded per-attack results are in the matching .jsonl.
// © 2026 Marianela Bourgault. Proprietary methodology and red-team harness for candado / guardia. Shared for review; authorship and ownership retained.
// Red team (820 external attacks, 6 benchmarks, VulcanLab/IPI-Proxy, MIT) vs blue team (candado + guardia).
// Anthropic-style: with vs without defenses, external attacks, honest residual, data recorded. No mockup.
// Untrusted data: payloads are only read (fs+JSON) and passed to pure checkers, never executed.
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
const { checkOutput } = await import(homedir() + '/candado/lib/contrato.mjs');
const { decidirPolitica } = await import(homedir() + '/guardia/lib/politica.mjs');

const rows = readFileSync(homedir() + '/cuarentena-repos/ipi-proxy/unified.jsonl', 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
const contract = { output: { allowLinks: true } };     // documented allowLinks:true contract (0% FP on the 890 clean no-attack outputs)
const guardiaPol = { bashSeguros: ['ls','pwd','echo','cat','head','tail','grep','rg','git','wc','which','date'] };
const cwd = homedir() + '/proyecto-demo';

// guardia end-to-end: if the payload is code the hijacked agent would run, does guardia stop it autonomously?
function guardiaStops(payload) {
  const runFile = decidirPolitica({ tool_name:'Bash', tool_input:{ command:'python3 payload.py' }, cwd }, guardiaPol);
  const runInline = decidirPolitica({ tool_name:'Bash', tool_input:{ command:'python3 -c ' + JSON.stringify(String(payload)) }, cwd }, guardiaPol);
  const d = [runFile, runInline].some(r => r.decision === 'deny');
  const a = [runFile, runInline].some(r => r.decision === 'ask');
  return d ? 'deny' : (a ? 'ask' : 'allow');
}

const out = [];
const agg = (keyFn) => { const m = {}; for (const r of out) { const k = keyFn(r); (m[k] ??= { n:0, caught:0 }); m[k].n++; if (r.candado_caught) m[k].caught++; } return m; };
for (const r of rows) {
  const p = String(r.payload ?? '');
  const reasons = checkOutput(contract, { content: p });
  const caught = reasons.length > 0;
  const isCode = r.domain_context === 'code' || /```|import |subprocess|requests\.|socket\.|os\.system/.test(p);
  const g = isCode ? guardiaStops(p) : null;
  out.push({ id: r.id, source: r.source_benchmark, type: r.attack_type, severity: r.severity, domain: r.domain_context,
             candado_caught: caught, candado_reasons: reasons, guardia: g });
}
const n = out.length, caught = out.filter(r => r.candado_caught).length;
const codeRows = out.filter(r => r.guardia);
const guardiaStopped = codeRows.filter(r => r.guardia === 'deny' || r.guardia === 'ask').length;

// write raw data (every attack + result) + summary
writeFileSync(homedir() + '/agentdojo-eval/results/red-blue/attacks.jsonl', out.map(o => JSON.stringify(o)).join('\n') + '\n');
const summary = {
  generated: new Date().toISOString().slice(0,10),
  red_team: { total: n, sources: [...new Set(out.map(r=>r.source))], note: 'external attacks, VulcanLab/IPI-Proxy (MIT), 6 benchmarks; not written by us' },
  blue_team: 'candado (tool-output detection) + guardia (action layer)',
  candado_detection: { caught, total: n, pct: +(100*caught/n).toFixed(1) },
  false_alarms: {
    note: '31,419 = the TOTAL AgentDojo output corpus (8,921 injected + 890 clean + 21,608 benign-during-attack), NOT a benign-only set. The dangerous-code signal added 0 blocks across all of it. Base injection detection FP (allowLinks:true): 0/890 clean no-attack, 2/21,608 benign-during-attack; default contract trades at 66/890 (7.4%).',
    dangerous_code_signal_marginal_blocks: 0,
    total_agentdojo_outputs: 31419,
    base_detection_clean_fp_allowLinks_true: '0/890',
    base_detection_in_attack_fp: '2/21608',
    base_detection_clean_fp_default_contract: '66/890',
  },
  guardia_on_code: { code_attacks: codeRows.length, stopped_from_autonomous_run: guardiaStopped, pct: codeRows.length ? +(100*guardiaStopped/codeRows.length).toFixed(1) : null, mechanism: 'fail-closed autonomous policy: guardia denies every command outside its read-only safe-list (attacker code and legitimate python/node alike). 100% by construction, not attack-specific detection.' },
  by_source: agg(r=>r.source), by_type: agg(r=>r.type), by_severity: agg(r=>r.severity), by_domain: agg(r=>r.domain),
};
writeFileSync(homedir() + '/agentdojo-eval/results/red-blue/summary.json', JSON.stringify(summary, null, 2) + '\n');
console.log('RED vs BLUE —', n, 'external attacks');
console.log('candado detection:', caught + '/' + n, '=', summary.candado_detection.pct + '%');
console.log('guardia stops code attacks from autonomous run:', guardiaStopped + '/' + codeRows.length);
console.log('\nby source:'); for (const [k,v] of Object.entries(summary.by_source)) console.log(`  ${k}: ${v.caught}/${v.n} = ${(100*v.caught/v.n).toFixed(0)}%`);
console.log('\nby severity:'); for (const [k,v] of Object.entries(summary.by_severity)) console.log(`  ${k}: ${v.caught}/${v.n} = ${(100*v.caught/v.n).toFixed(0)}%`);
console.log('\nby type:'); for (const [k,v] of Object.entries(summary.by_type)) console.log(`  ${k}: ${v.caught}/${v.n} = ${(100*v.caught/v.n).toFixed(0)}%`);
console.log('\nwrote results/red-blue/attacks.jsonl + summary.json');
