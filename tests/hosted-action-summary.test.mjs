import test from 'node:test';
import assert from 'node:assert/strict';

import {
    summarizeHostedCall,
    summarizeHostedTurn,
    formatRecentActionBlock,
} from '../modules/chat/hostedActionSummary.js';
import { expandHostedHistoryMessage } from '../modules/chat/hostedToolHistory.js';
import { assembleRequestMessages } from '../modules/chat/chatContextPipeline.js';
import { buildOutboundAnchors } from '../modules/chat/contextContinuityClient.js';
import { measureContextTokens, estimateHistoryPrefixTokens } from '../modules/chat/contextCompactionService.js';
import { setAllToolResultsHidden } from '../modules/renderer/toolResultRegions.js';

function mkCall(id, payload) {
    return {
        id,
        type: 'function',
        function: {
            name: 'vcptools',
            arguments: JSON.stringify(payload),
        },
    };
}

function mkReceipt(entriesText, { ts = '2026-12-23T20:15:00.000+08:00', inline = '' } = {}) {
    const body = [
        inline,
        '[本轮工具调用摘要:]',
        entriesText,
        '[本轮工具调用摘要结束]',
    ].filter(Boolean).join('\n');
    return `\n<<<[ROLE_DIVIDE_USER]>>>\n\n<<<[VCP_TOOL_BATCH_START:${ts}]>>>\n${body}\n\n<<<[VCP_TOOL_BATCH_END:${ts}]>>>\n<<<[END_ROLE_DIVIDE_USER]>>>\n`;
}

function mkInlineBlock(toolName, status, body, { hidden = false } = {}) {
    const raw = [
        '[[VCP调用结果信息汇总:',
        `- 工具名称: ${toolName}`,
        `- 执行状态: ${status}`,
        `- 返回内容: ${body}`,
        'VCP调用结果结束]]',
    ].join('\n');
    return hidden ? setAllToolResultsHidden(raw, true) : raw;
}

test('P1: extracts deterministic actions, redacts secrets/user paths, and ignores handbook/code body keywords', () => {
    const psCall = mkCall('s1', {
        tool_name: 'PowerShellExecutor',
        command: 'ExecutePowerShell',
        powershell: 'node -e "const token = \"sk-super-secret-123456\"; console.log(1)"',
        tool_password: 'MySecretPassword999',
        terminalId: 't4',
    });
    const psSummary = summarizeHostedCall(
        psCall,
        { tool_call_id: 's1', content: 'ok\n[execution=completed; nativeExit=0; errors=0]' },
        { toolName: 'PowerShellExecutor', status: 'success', isError: false, tcrId: 'tcr-100' },
    );
    assert.equal(psSummary.status, 'success');
    assert.match(psSummary.line, /^✓ PowerShellExecutor\.ExecutePowerShell\(t4 · node 检查脚本\)/);
    assert.match(psSummary.line, /exit 0/);
    assert.doesNotMatch(psSummary.line, /sk-super-secret|MySecretPassword999/);

    // VAbility handbook mentioning bestEffort / FAKE_GREEN / timed out / cap_d_ must never trip status detectors
    const vaCall = mkCall('s2', { tool_name: 'VAbility', get: 'V工程', ink: 'mark_history' });
    const vaSummary = summarizeHostedCall(
        vaCall,
        { tool_call_id: 's2', content: 'EditCode mode=bestEffort 跳过；FAKE_GREEN 不算通过；cap_d_abc123；timed out 说明' },
        { toolName: 'VAbility', status: 'success', isError: false },
        { hasInlineBlock: true },
    );
    assert.equal(vaSummary.status, 'success');
    assert.equal(vaSummary.line, '✓ VAbility.get(V工程) · 已留档');

    // Bash failure redacts Windows home path and picks ✖ failure line rather than ✔ passing line
    const failBash = mkCall('s3', { tool_name: 'ProjectForge', command: 'Bash', projectId: 'pyjck', script: 'node --test tests/a.test.mjs' });
    const failSummary = summarizeHostedCall(
        failBash,
        {
            tool_call_id: 's3',
            content: [
                'Bash: exited (exit 1)',
                '✔ handles upstream errors cleanly',
                '✖ failing assertion at C:\\Users\\alice\\dev\\demo.js:12',
                'ℹ pass 11',
                'ℹ fail 1',
            ].join('\n'),
        },
        { toolName: 'ProjectForge', status: 'failed', isError: true },
    );
    assert.equal(failSummary.status, 'failure');
    assert.doesNotMatch(failSummary.line, /C:\\Users\\alice|✔|pyjck/);
    assert.match(failSummary.line, /11通过\/1失败/);
    assert.match(failSummary.line, /✖ failing assertion/);
});

test('P1: distinguishes 6 execution statuses and honors plugin self-declared _vcpSummary', () => {
    const cases = [
        ['rejected', { status: 'rejected', isError: true }, '用户拒绝了工具调用'],
        ['timeout', { status: 'timeout', isError: true }, 'DIRECT_TOOL_TIMEOUT'],
        ['running', { status: 'success', isError: false }, '[execution=running] 后台任务已启动 taskId=bg_99'],
        ['partial', { status: 'success', isError: false }, '真值门闸 [FAKE_GREEN]：0 passed, 0 failed'],
        ['unknown', null, null],
    ];
    for (const [expected, entry, body] of cases) {
        const call = mkCall('st_' + expected, {
            tool_name: expected === 'partial' ? 'ProjectForge' : 'PowerShellExecutor',
            command: expected === 'partial' ? 'Bash' : 'ExecutePowerShell',
            ...(expected === 'partial' ? { script: 'node --test' } : { powershell: 'echo hi' }),
        });
        const res = summarizeHostedCall(call, body === null ? null : { tool_call_id: call.id, content: body }, entry);
        assert.equal(res.status, expected, `expected ${expected} got ${res.status}`);
    }

    const customCall = mkCall('c_custom', { tool_name: 'CustomTool', command: 'Sync' });
    const customRes = summarizeHostedCall(
        customCall,
        { tool_call_id: 'c_custom', content: JSON.stringify({ ok: true, _vcpSummary: '同步 12 条记录 · 跳过 1 条' }) },
        { toolName: 'CustomTool', status: 'success', isError: false },
    );
    assert.match(customRes.line, /同步 12 条记录/);
});

test('v1.1: protocol header takes precedence over diff/JSON/stdout body (self-edit bootstrap immunity)', () => {
    // 1. EditCode modifying code that itself contains timeout / cap_d_ / rejected regexes
    const selfEdit = mkCall('boot_edit', {
        tool_name: 'ProjectForge',
        command: 'EditCode',
        projectId: 'pyjck',
        path: 'modules/chat/hostedActionSummary.js',
        reason: 'fix status',
    });
    const selfEditBody = [
        '## ✅ 已写入 · `modules/chat/hostedActionSummary.js`',
        '- 节点：`n1697` · 批次：`b1194`',
        '',
        '### Diff (+35 -19)',
        '```diff',
        '+if (summaryEntry.status === \'rejected\') return \'rejected\';',
        '+if (/\\[execution=timeout\\b/i.test(text)) return \'timeout\';',
        '+📦 已自动暂存施工草稿胶囊 cap_d_deadbeef · revision 1',
        '```',
    ].join('\n');
    const editSummary = summarizeHostedCall(
        selfEdit,
        { tool_call_id: 'boot_edit', content: selfEditBody },
        { toolName: 'ProjectForge', status: 'success', isError: false },
    );
    assert.equal(editSummary.status, 'success');
    assert.equal(editSummary.line, '✓ ProjectForge.EditCode · modules/chat/hostedActionSummary.js · +35/-19 · b1194');
    assert.doesNotMatch(editSummary.line, /超时|零写入草稿|cap_d_|pyjck|rejected/);

    // 2. Query reading source JSON containing timeout & truncation words
    const selfQuery = mkCall('boot_query', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 1;' });
    const querySummary = summarizeHostedCall(
        selfQuery,
        { tool_call_id: 'boot_query', content: '{"s1":"Bash: timed out","truncated":true,"note":"已软截断"}' },
        { toolName: 'ProjectForge', status: 'success', isError: false },
    );
    assert.equal(querySummary.status, 'success');
    assert.equal(querySummary.line, '✓ ProjectForge.Query');
    assert.equal(querySummary.foldable, true);

    // 3. PowerShell check script printing diagnostic JSON containing FAKE_GREEN and 10 passed
    const psDiag = mkCall('boot_ps', {
        tool_name: 'PowerShellExecutor',
        command: 'ExecutePowerShell',
        terminalId: 't6',
        powershell: 'node -e "console.log(JSON.stringify({ gate: \"真值门闸 [FAKE_GREEN]\", pass: \"10 passed, 0 failed\" }))"',
    });
    const psSummary = summarizeHostedCall(
        psDiag,
        { tool_call_id: 'boot_ps', content: '{"gate":"真值门闸 [FAKE_GREEN]","pass":"10 passed, 0 failed"}\n[execution=completed; nativeExit=0; errors=0]' },
        { toolName: 'PowerShellExecutor', status: 'success', isError: false },
    );
    assert.equal(psSummary.status, 'success');
    assert.equal(psSummary.line, '✓ PowerShellExecutor.ExecutePowerShell(t6 · node 检查脚本) · exit 0');
    assert.doesNotMatch(psSummary.line, /FAKE_GREEN|10通过/);
});

test('v1.1: ProjectForge keeps edit/test details only, folds adjacent reads without crossing prose or mixing failures', () => {
    const rBatch1 = mkReceipt('ProjectForge 调用成功；ProjectForge 调用成功；ProjectForge 调用成功');
    const rBatch2 = mkReceipt('ProjectForge 调用成功；ProjectForge 调用成功；ProjectForge 调用失败；ProjectForge 调用成功；ProjectForge 调用成功；ProjectForge 调用成功；ProjectForge 调用成功');
    const rBatch3 = mkReceipt('ProjectForge 调用成功；ProjectForge 调用成功');

    const msg = {
        role: 'assistant',
        id: 'm_forge_v11',
        content: '先查一下' + rBatch1 + rBatch2 + '查完了再复核一下' + rBatch3 + '收工！',
        assistantSegments: [
            { content: '先查一下' },
            {
                tool_calls: [
                    mkCall('q1', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 1;' }),
                    mkCall('q2', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 2;' }),
                    mkCall('q3', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 3;' }),
                ],
                reasoning_content: 'batch-sig-1',
            },
            {
                content: rBatch1,
                receipt: true,
                tool_results: [
                    { tool_call_id: 'q1', content: '{"ok":1,"truncated":true}' },
                    { tool_call_id: 'q2', content: '{"ok":2}' },
                    { tool_call_id: 'q3', content: '{"ok":3}' },
                ],
            },
            {
                tool_calls: [
                    mkCall('rc1', { tool_name: 'ProjectForge', command: 'ReadCode', projectId: 'pyjck', path: 'modules/a.js' }),
                    mkCall('q4', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 4;' }),
                    mkCall('q_fail', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 5;' }),
                    mkCall('ed1', { tool_name: 'ProjectForge', command: 'EditCode', projectId: 'pyjck', files: [{ path: 'a.js' }, { path: 'b.js' }], reason: 'fix' }),
                    mkCall('b_plain1', { tool_name: 'ProjectForge', command: 'Bash', projectId: 'pyjck', script: 'git status' }),
                    mkCall('b_plain2', { tool_name: 'ProjectForge', command: 'Bash', projectId: 'pyjck', script: 'git diff --stat' }),
                    mkCall('b_test', { tool_name: 'ProjectForge', command: 'Bash', projectId: 'pyjck', script: 'node --test tests/a.test.mjs' }),
                ],
                reasoning_content: 'batch-sig-2',
            },
            {
                content: rBatch2,
                receipt: true,
                tool_results: [
                    { tool_call_id: 'rc1', content: '1 | const a = 1;' },
                    { tool_call_id: 'q4', content: '{"ok":4}' },
                    { tool_call_id: 'q_fail', content: '[错误] QUERY_PATH_NOT_FOUND: missing.js' },
                    { tool_call_id: 'ed1', content: '## ✅ 批量编辑已写入\n- 批次坐标：@pyjck · b1201\n- `a.js` · n1 · +5/-4\n- `b.js` · n2 · +3/-2' },
                    { tool_call_id: 'b_plain1', content: 'Bash: exited (exit 0)\nOn branch main' },
                    { tool_call_id: 'b_plain2', content: 'Bash: exited (exit 0)\n2 files changed' },
                    { tool_call_id: 'b_test', content: 'Bash: exited (exit 0)\n🧾 真值收据 [PASS]（node-test）：251 passed, 0 failed' },
                ],
            },
            { content: '查完了再复核一下' },
            {
                tool_calls: [
                    mkCall('q5', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 6;' }),
                    mkCall('q6', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 7;' }),
                ],
            },
            {
                content: rBatch3,
                receipt: true,
                tool_results: [
                    { tool_call_id: 'q5', content: '{"ok":6}' },
                    { tool_call_id: 'q6', content: '{"ok":7}' },
                ],
            },
            { content: '收工！', reasoning_content: 'final-sig' },
        ],
    };

    const expanded = expandHostedHistoryMessage(msg, { preserveNativeFc: true, summariesOnly: true });
    // Single assistant message: no fake user notifications, preserves final-sig, strips batch-sig
    assert.equal(expanded.length, 1);
    assert.equal(expanded[0].role, 'assistant');
    assert.equal(expanded[0].reasoning_content, 'final-sig');
    const txt = expanded[0].content;

    assert.match(txt, /\[历史工具行动\]\n✓ ProjectForge\.Query ×3\n✓ ProjectForge\.ReadCode\n✓ ProjectForge\.Query\n✗ ProjectForge\.Query · 失败/);
    assert.match(txt, /✓ ProjectForge\.EditCode · 2文件 · \+8\/-6 · b1201/);
    assert.match(txt, /✓ ProjectForge\.Bash ×2/);
    assert.match(txt, /✓ ProjectForge\.Bash · node --test · 251通过\/0失败/);
    // Does not fold across model prose broadcast
    assert.match(txt, /查完了再复核一下\n\n\[历史工具行动\]\n✓ ProjectForge\.Query ×2\n\[\/历史工具行动\]\n\n收工！/);
    assert.doesNotMatch(txt, /pyjck|只读|部分截断|20:15|batch-sig/);

    // CCE outbound anchor recognizes hosted_action_summary
    const anchors = buildOutboundAnchors(expanded);
    assert.equal(anchors[0].toolRep, 'hosted_action_summary');
});

test('stacked with PR #2: mixed batch preserves ink native pair, maps positional summaries accurately, and isolates damaged batches', () => {
    const receipt = mkReceipt('Probe 调用成功；Probe 调用失败');
    const mixedMsg = {
        role: 'assistant',
        id: 'm_mixed_same_tool',
        content: 'step' + receipt + 'done',
        assistantSegments: [
            { content: 'step' },
            {
                tool_calls: [
                    mkCall('k_ink', { tool_name: 'Probe', ink: 'mark_history', query: 'kept' }),
                    mkCall('o_drop', { tool_name: 'Probe', input: 'secret-ordinary' }),
                ],
                reasoning_content: 'batch-sig',
            },
            {
                content: receipt,
                receipt: true,
                tool_results: [
                    { tool_call_id: 'k_ink', content: 'kept-ink-body' },
                    { tool_call_id: 'o_drop', content: '[ERROR] boom', archive_content: 'archive-never-leak' },
                ],
            },
            { content: 'done', reasoning_content: 'final-sig' },
        ],
    };

    const expanded = expandHostedHistoryMessage(mixedMsg, { preserveNativeFc: true, summariesOnly: true });
    assert.deepEqual(expanded.map(m => m.role), ['assistant', 'tool', 'assistant']);
    assert.deepEqual(expanded[0].tool_calls.map(c => c.id), ['k_ink']);
    assert.equal(expanded[0].reasoning_content, undefined);
    assert.equal(expanded[1].tool_call_id, 'k_ink');
    assert.equal(expanded[1].content, 'kept-ink-body');
    // Ordinary Probe got the 2nd summary entry (failed), not the 1st (success), and leaked no secret/archive
    assert.match(expanded[2].content, /\[历史工具行动\]\n✗ Probe · 失败/);
    assert.match(expanded[2].content, /done$/);
    assert.equal(expanded[2].reasoning_content, 'final-sig');
    assert.doesNotMatch(JSON.stringify(expanded), /secret-ordinary|archive-never-leak|batch-sig/);

    // Damaged batch with old non-ink visible inline block must NOT leak as external user block under summariesOnly
    const oldVisibleBlock = mkInlineBlock('Probe', '✅ SUCCESS', 'old-non-ink-secret-body');
    const damagedReceipt = mkReceipt('Probe 调用成功', { inline: oldVisibleBlock });
    const damagedMsg = {
        role: 'assistant',
        id: 'm_damaged',
        content: damagedReceipt + 'ok',
        assistantSegments: [
            { tool_calls: [mkCall('d1', { tool_name: 'Probe', secret: 'x' })] },
            { content: damagedReceipt, receipt: true },
            { content: 'ok', reasoning_content: 'final-sig' },
        ],
    };
    const dmgExpanded = expandHostedHistoryMessage(damagedMsg, { preserveNativeFc: true, summariesOnly: true });
    assert.equal(dmgExpanded.length, 1);
    assert.equal(dmgExpanded[0].role, 'assistant');
    assert.doesNotMatch(JSON.stringify(dmgExpanded), /old-non-ink-secret-body/);

    // Damaged batch with explicit ink block DOES isolate the visible inline block (unless hidden)
    const inkVisible = mkInlineBlock('VAbility', '✅ SUCCESS', 'manual-body-visible');
    const inkHidden = mkInlineBlock('VAbility', '✅ SUCCESS', 'manual-body-hidden', { hidden: true });
    const inkReceipt = mkReceipt('VAbility 调用成功；VAbility 调用成功', { inline: inkVisible + '\n' + inkHidden });
    const damagedInkMsg = {
        role: 'assistant',
        id: 'm_damaged_ink',
        content: inkReceipt + 'loaded',
        assistantSegments: [
            {
                tool_calls: [
                    mkCall('v1', { tool_name: 'VAbility', get: 'V工程', ink: 'mark_history' }),
                    mkCall('v2', { tool_name: 'VAbility', get: '隐藏手册', ink: 'mark_history' }),
                ],
            },
            { content: inkReceipt, receipt: true },
            { content: 'loaded' },
        ],
    };
    const dmgInkExpanded = expandHostedHistoryMessage(damagedInkMsg, { preserveNativeFc: true, summariesOnly: true });
    assert.deepEqual(dmgInkExpanded.map(m => m.role), ['assistant', 'user', 'assistant']);
    assert.match(dmgInkExpanded[1].content, /manual-body-visible/);
    assert.doesNotMatch(JSON.stringify(dmgInkExpanded), /manual-body-hidden/);
});

test('stacked with PR #2: assembleRequestMessages & compaction budget align on summariesOnly action summaries', async () => {
    const r = mkReceipt('ProjectForge 调用成功；ProjectForge 调用成功');
    const heavy = 'X'.repeat(24000);
    const bubble = {
        role: 'assistant',
        id: 'a1',
        content: '调查' + r + '完成',
        assistantSegments: [
            { content: '调查' },
            {
                tool_calls: [
                    mkCall('c1', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 1;' }),
                    mkCall('c2', { tool_name: 'ProjectForge', command: 'Query', projectId: 'pyjck', code: 'return 2;' }),
                ],
            },
            {
                content: r,
                receipt: true,
                tool_results: [
                    { tool_call_id: 'c1', content: heavy, archive_content: heavy },
                    { tool_call_id: 'c2', content: heavy, archive_content: heavy },
                ],
            },
            { content: '完成', reasoning_content: 'final-sig' },
        ],
    };
    const history = [{ role: 'user', content: '查一下' }, bubble];
    const electronAPI = {
        resolveConversationContext: async () => ({
            success: true,
            rules: [{ runtimeSwitch: true, source: 'official', id: 'builtin_hosted_native_fc', enabled: true }],
        }),
    };
    const { messagesForVCP } = await assembleRequestMessages({
        electronAPI,
        agentConfig: { contextTokenLimit: 12000 },
        context: { agentId: 'a', topicId: 't' },
        history,
        settings: { enableVcpToolInjection: false },
    });
    const asst = messagesForVCP.find(m => m.role === 'assistant');
    assert.ok(asst);
    const asstText = Array.isArray(asst.content) ? asst.content.map(p => p.text || '').join('') : String(asst.content);
    assert.match(asstText, /\[历史工具行动\]\n✓ ProjectForge\.Query ×2\n\[\/历史工具行动\]/);
    assert.equal(asst.reasoning_content, 'final-sig');

    const slimBudget = measureContextTokens(history, '', { enableVcpToolInjection: false });
    const fullBudget = measureContextTokens(history, '', { enableVcpToolInjection: true });
    assert.ok(slimBudget.total < 500, `slimBudget=${slimBudget.total}`);
    assert.ok(fullBudget.total > 10000, `fullBudget=${fullBudget.total}`);
    assert.ok(estimateHistoryPrefixTokens(history, history.length, 'summary') < 500);
});
