// modules/chat/hostedActionSummary.js
//
// Deterministic cross-turn action summary generator for hosted native FC history.
// Pure ES2022 (zero Node/DOM dependencies): shared by Chromium renderer and `node --test`.
//
// Design invariants:
// 1. Never invokes an LLM.
// 2. Uses strict allow-list argument extraction (never leaks passwords, tokens, raw code/scripts or prose bodies).
// 3. Preserves explicit `ink:mark_history` inline tool result blocks separately so untrusted external text never poses as assistant speech.
// 4. Never emits fake `tool_call_id`s or executable `<<<[TOOL_REQUEST]>>>` / `<<<[VCP_TOOL_BATCH_START:` markers inside assistant action blocks.

import { parseHostedToolSummaryText } from '../renderer/hostedToolSummary.js';
import { collectToolResultRanges, isToolResultHidden } from '../renderer/toolResultRegions.js';

export const ACTION_SUMMARY_START_PREFIX = '[历史工具行动';
export const ACTION_SUMMARY_END_MARKER = '[/历史工具行动]';
export const DEFAULT_RECENT_SUMMARY_TURNS = 4;
export const DEFAULT_RECENT_BATCH_MAX_CHARS = 1800;
export const DEFAULT_RECENT_MSG_MAX_CHARS = 3600;
export const DEFAULT_DISTANT_MSG_MAX_CHARS = 1600;

const SUMMARY_BLOCK_RE = /\[本轮工具调用摘要:\]([\s\S]*?)\[本轮工具调用摘要结束\]/gu;
const BATCH_START_TS_RE = /<<<\[VCP_TOOL_BATCH_START:([^\]\r\n]+)\]>>>/u;
const HOSTED_SUMMARY_PLACEHOLDER = '原始结果保留上下文摘要';

const SENSITIVE_KEY_RE = /^(?:tool_password|password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|authorization|auth|cookie|credential|private_key|content|replace|target|body|html|markdown|code|powershell|script|cmd|stdin|input|raw|data|b64_json|base64|multimodaldata|prompt|message|edits|files|systemprompt|reasoning_content)$/i;

const GENERIC_TARGET_KEYS = [
    'projectid',
    'project',
    'path',
    'filepath',
    'directorypath',
    'from',
    'sourcepath',
    'to',
    'destinationpath',
    'symbol',
    'qualifiedname',
    'targettool',
    'url',
    'query',
    'keyword',
    'title',
    'filename',
    'topic_name',
    'topic_id',
    'agent_name',
    'taskid',
    'batch',
    'node',
    'id',
];

const STATUS_ICONS = Object.freeze({
    success: '✓',
    failure: '✗',
    rejected: '⊘',
    timeout: '⏱',
    running: '⏳',
    partial: '⚠',
    cancelled: '⚠',
    skipped: '⚠',
    unknown: '⚠',
});

const FORGE_WRITE_COMMANDS = new Set([
    'editcode', 'createfile', 'removefile', 'movefile', 'movecode', 'copycode', 'rollback', 'resolveedit',
]);
const FORGE_READ_COMMANDS = new Set([
    'readcode', 'outline', 'findsymbol', 'references', 'trace',
    'searchhistory', 'getnodediff', 'federatedimpact', 'listworkspaces',
    'listprojects', 'searchprojects', 'getproject', 'listmounts',
]);
const FORGE_META_COMMANDS = new Set([
    'createproject', 'updatetodos', 'submitreport', 'registerworktopic',
    'mountrepo', 'removemount', 'deleteprojects', 'restoreprojects', 'purgeprojects', 'createworkspace',
]);

const FORGE_TRUTH_GATE_LINE_RE = /^(?:🧾\s*)?(?:\*\*)?真值门闸\s*\[FAKE_GREEN\]/mu;
const FORGE_TRUTH_RECEIPT_LINE_RE = /^(?:🧾\s*)?(?:\*\*)?真值(?:收据|门闸)\s*\[(PASS|FAIL|FAKE_GREEN)\](?:\*\*)?[^：\r\n]*[：:]\s*(\d+)\s*passed,\s*(\d+)\s*failed/mu;

function extractProtocolHeader(resultText) {
    if (typeof resultText !== 'string' || !resultText) return '';
    const cleaned = resultText
        .replace(/<system-reminder>[\s\S]*?<\/system-reminder>/giu, '')
        .trim();
    if (!cleaned) return '';
    const cutMarkers = [
        cleaned.indexOf('\n### Diff'),
        cleaned.indexOf('\n```'),
    ].filter(idx => idx >= 0);
    const bounded = cutMarkers.length ? cleaned.slice(0, Math.min(...cutMarkers)) : cleaned;
    return bounded.split(/\r?\n/u).slice(0, 16).join('\n').slice(0, 960);
}

function hasForgeWriteSuccess(headText) {
    if (!headText) return false;
    return /^##\s*✅\s*(?:已写入|批量编辑已写入|已新建|已删除|已移动|已回退|已复制|已解析)/u.test(headText)
        || /^\[Query 已原子提交\]\s*@[A-Za-z0-9_-]+\s*·\s*b\d+/u.test(headText);
}

function isJsonLikePayload(text) {
    return /^\s*(?:\{|\[(?:\s*(?:\{|\[|"|-?\d|true\b|false\b|null\b|\])))/u.test(text);
}

function clipUtf16(text, maxChars) {
    if (typeof text !== 'string' || text.length <= maxChars) return text;
    if (maxChars <= 1) return '…';
    let end = maxChars - 1;
    const code = text.charCodeAt(end - 1);
    if (code >= 0xD800 && code <= 0xDBFF) end -= 1;
    return `${text.slice(0, Math.max(0, end))}…`;
}

function sanitizeInline(value, maxChars = 64) {
    if (value === null || value === undefined) return '';
    let str = String(value)
        .replace(/<<<\[[^\]]*\]>>>/gu, '[tag]')
        .replace(/\[\[VCP调用结果信息汇总:|VCP调用结果结束\]\]/gu, '[receipt]')
        .replace(/\[(?:\/)?历史工具行动[^\]]*\]/gu, '[action]')
        .replace(/[\r\n\t]+/gu, ' ')
        .replace(/\s{2,}/gu, ' ')
        .trim();
    if (!str) return '';
    return clipUtf16(str, maxChars);
}

function flattenResultContent(content) {
    if (typeof content === 'string') return content;
    if (Array.isArray(content)) {
        return content
            .map(part => (typeof part === 'string' ? part : (typeof part?.text === 'string' ? part.text : '')))
            .filter(Boolean)
            .join('\n');
    }
    return typeof content?.text === 'string' ? content.text : '';
}

function stripKeySuffix(key) {
    return String(key || '').replace(/\d+$/u, '').trim().toLowerCase();
}

function getArg(args, ...names) {
    if (!args || typeof args !== 'object') return undefined;
    const wanted = names.map(n => n.toLowerCase());
    for (const target of wanted) {
        for (const [k, v] of Object.entries(args)) {
            if (k.toLowerCase() === target && v !== undefined && v !== null && v !== '') return v;
        }
    }
    return undefined;
}

function getSafeStringArg(args, maxChars, ...names) {
    const val = getArg(args, ...names);
    if (typeof val === 'string') return sanitizeInline(val, maxChars);
    if (typeof val === 'number' || typeof val === 'boolean') return String(val);
    return '';
}

function formatSafePath(rawPath, maxChars = 48) {
    const str = sanitizeInline(rawPath, 240);
    if (!str) return '';
    const isAbs = /^[a-zA-Z]:[\\/]|^\/|^\\\\/u.test(str);
    const normalized = str.replace(/\\/gu, '/');
    const parts = normalized.split('/').filter(Boolean);
    if (isAbs && parts.length > 3) {
        return clipUtf16(`…/${parts.slice(-3).join('/')}`, maxChars);
    }
    if (normalized.length > maxChars && parts.length > 2) {
        return clipUtf16(`…/${parts.slice(-2).join('/')}`, maxChars);
    }
    return clipUtf16(normalized, maxChars);
}

function formatSafeUrl(rawUrl, maxChars = 44) {
    const str = sanitizeInline(rawUrl, 240);
    if (!str) return '';
    try {
        const parsed = new URL(str);
        const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
        return clipUtf16(`${parsed.host}${pathPart}`, maxChars);
    } catch {
        return clipUtf16(str.split(/[?#]/u)[0], maxChars);
    }
}

function formatShortTimestamp(rawTs) {
    if (typeof rawTs !== 'string' || !rawTs.trim()) return '';
    if (rawTs.trim() === 'silent') return '静默';
    const m = /T(\d{2}:\d{2})/u.exec(rawTs);
    if (m) return m[1];
    return sanitizeInline(rawTs, 16);
}

function parseCallEnvelope(call) {
    const fnName = typeof call?.function?.name === 'string' ? call.function.name.trim() : '';
    const rawArgs = call?.function?.arguments;
    let parsed = null;
    if (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)) {
        parsed = rawArgs;
    } else if (typeof rawArgs === 'string' && rawArgs.trim()) {
        try {
            const obj = JSON.parse(rawArgs);
            if (obj && typeof obj === 'object' && !Array.isArray(obj)) parsed = obj;
        } catch {
            parsed = null;
        }
    }
    if (fnName === 'vcptools' && parsed) {
        const tn = typeof parsed.tool_name === 'string' ? parsed.tool_name.trim() : '';
        if (tn) return { toolName: tn, args: parsed, isJev: false };
        const jevKey = Object.keys(parsed).find(k => k.toLowerCase() === 'jev');
        if (jevKey && typeof parsed[jevKey] === 'string' && parsed[jevKey].trim()) {
            return { toolName: 'JEV', args: parsed, isJev: true };
        }
    }
    return { toolName: fnName || 'tool', args: parsed || {}, isJev: /^jev$/iu.test(fnName) };
}

function parseInlineBlockMeta(rawBlock) {
    const toolName = /(?:^|\r?\n)- 工具名称:[ \t]*([^\r\n]+)/u.exec(rawBlock)?.[1]?.trim() || '';
    const statusText = /(?:^|\r?\n)- 执行状态:[ \t]*([^\r\n]+)/u.exec(rawBlock)?.[1]?.trim() || '';
    const body = /(?:^|\r?\n)- 返回内容:[ \t]?([\s\S]*?)(?:\r?\nVCP调用结果结束\]\])$/u.exec(rawBlock)?.[1] ?? '';
    const failed = /❌|\b(?:ERROR|FAILED|FAILURE|FAIL)\b|失败|拒绝|超时/iu.test(statusText);
    return { toolName, statusText, body, isError: failed, rawBlock };
}

/**
 * Split a raw receipt batch into explicit `ink:mark_history` inline blocks,
 * parsed summary entries, and batch timestamp.
 */
export function inspectReceiptBatch(receiptText) {
    const raw = typeof receiptText === 'string' ? receiptText : '';
    const tsMatch = BATCH_START_TS_RE.exec(raw);
    const timestamp = tsMatch ? tsMatch[1] : '';
    const inlineRanges = raw ? collectToolResultRanges(raw, []) : [];
    const inlineBlocks = [];
    let outside = '';
    let cursor = 0;
    for (const range of inlineRanges) {
        outside += raw.slice(cursor, range.start);
        const blockRaw = raw.slice(range.start, range.end);
        const hidden = isToolResultHidden(blockRaw);
        inlineBlocks.push({ ...parseInlineBlockMeta(blockRaw), hidden });
        cursor = range.end;
    }
    outside += raw.slice(cursor);

    const summaryEntries = [];
    if (outside.includes('[本轮工具调用摘要:]')) {
        SUMMARY_BLOCK_RE.lastIndex = 0;
        let m;
        while ((m = SUMMARY_BLOCK_RE.exec(outside)) !== null) {
            const parsed = parseHostedToolSummaryText(m[1]);
            if (parsed.hasStructuredSummary && parsed.entries.length) {
                summaryEntries.push(...parsed.entries);
            }
        }
    }
    return { timestamp, inlineBlocks, summaryEntries, raw };
}

function extractPluginSelfSummary(resultText) {
    const trimmed = typeof resultText === 'string' ? resultText.trim() : '';
    if (!trimmed || !trimmed.startsWith('{')) return '';
    try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object') {
            const declared = typeof parsed._vcpSummary === 'string'
                ? parsed._vcpSummary
                : (typeof parsed.vcpSummary === 'string' ? parsed.vcpSummary : '');
            if (declared.trim()) return sanitizeInline(declared, 110);
        }
    } catch {
        // Not a JSON result; ignore.
    }
    return '';
}

function extractErrorSnippet(resultText, { isShell = false } = {}) {
    const trimmed = typeof resultText === 'string' ? resultText.trim() : '';
    if (!trimmed) return '';
    const clean = trimmed
        .replace(/<system-reminder>[\s\S]*?<\/system-reminder>/giu, '')
        .replace(/^\s*\[(?:异步工具|工具)[^\r\n]*?\]:\s*/u, '')
        .replace(/[A-Za-z]:\\Users\\[^\\\s"'`]+/gu, '~')
        .replace(/\/(?:Users|home)\/[^/\s"'`]+/gu, '~')
        .trim();
    if (!clean) return '';
    if (/^\s*\{/u.test(clean) || /^\[错误\]/u.test(clean)) {
        const jsonErr = /"plugin_execution_error"\s*:\s*"([^"\\]{1,140}(?:\\.[^"\\]{0,80})*)"/u.exec(clean);
        if (jsonErr) {
            try {
                return sanitizeInline(JSON.parse(`"${jsonErr[1]}"`), 72);
            } catch {
                return sanitizeInline(jsonErr[1], 72);
            }
        }
    }
    const lines = clean.split(/\r?\n/u).map(l => l.trim()).filter(l =>
        l && !/^```|^\[stdout|^\[stderr|^Bash:\s*exited|^✔/i.test(l)
    );
    const strongErr = lines.find(l =>
        /^(?:✖|❌|🚨|\[错误\]|\[ERROR\]|AssertionError|TypeError|SyntaxError|ReferenceError|RangeError|Error:|Tool output blocked:|QUERY_[A-Z_]+|Bash:\s*timed\s*out|DIRECT_TOOL_TIMEOUT|\[execution=(?:error|failed|timeout))/u.test(l)
    );
    if (strongErr) return sanitizeInline(strongErr, 72);
    if (isShell) {
        const stderrIdx = clean.search(/^\[stderr\]/imu);
        if (stderrIdx >= 0) {
            const firstStderr = clean.slice(stderrIdx).split(/\r?\n/u).slice(1).map(l => l.trim()).find(Boolean);
            if (firstStderr) return sanitizeInline(firstStderr, 72);
        }
    }
    return '';
}

function resolveCallStatus(resultText, summaryEntry, inlineBlock, hasResult, { toolName = '', subCommand = '' } = {}) {
    const text = typeof resultText === 'string' ? resultText.trim() : '';
    const headText = extractProtocolHeader(text);
    const firstLine = headText.split(/\r?\n/u)[0]?.trim() || '';
    const lowerTool = String(toolName || '').trim().toLowerCase();
    const lowerCmd = String(subCommand || '').trim().toLowerCase();
    const isForge = lowerTool === 'projectforge';
    const isForgeBash = isForge && lowerCmd === 'bash';
    const isExternalShell = lowerTool === 'powershellexecutor'
        || lowerTool === 'linuxshellexecutor'
        || lowerTool === 'serverpowershellexecutor';
    const isAsyncCapable = isExternalShell || isForgeBash || /^(?:agentassistant|timedtask|downloadfile|background)/iu.test(lowerTool);
    const writeSuccess = isForge && hasForgeWriteSuccess(headText);

    if (summaryEntry) {
        if (summaryEntry.status === 'rejected') return 'rejected';
        if (summaryEntry.status === 'timeout') return 'timeout';
        if (summaryEntry.status === 'cancelled') return 'cancelled';
        if (summaryEntry.status === 'skipped') return 'skipped';
        if (summaryEntry.isError && !writeSuccess) return 'failure';
    }
    if (inlineBlock && !inlineBlock.hidden && inlineBlock.isError && !writeSuccess) return 'failure';
    if (writeSuccess) return 'success';

    if (text) {
        if (/^(?:manual\s*approval\s*was\s*rejected|approval\s*rejected|\[APPROVAL_REJECTED\]|用户拒绝了(?:工具|该|此)?执行)/iu.test(firstLine)) {
            return 'rejected';
        }
        if (/^(?:DIRECT_TOOL_TIMEOUT\b|Bash:\s*timed\s*out\b)/iu.test(firstLine)) {
            return 'timeout';
        }
        if (isExternalShell && !isJsonLikePayload(text) && /^\[execution=timeout\b/imu.test(text)) {
            return 'timeout';
        }
        if (isForgeBash && FORGE_TRUTH_GATE_LINE_RE.test(text)) {
            return 'partial';
        }
        if (
            /^(?:\[ERROR\]|\[错误\]|❌|Tool output blocked:|\[(?:异步工具|工具)[^\r\n]*?(?:返回了错误|执行失败|失败)|Bash:\s+exited\s+\(exit\s+[1-9]\d*\))/iu.test(firstLine)
            || /^\s*\{\s*"plugin_execution_error"\s*:/u.test(text)
            || (isExternalShell && !isJsonLikePayload(text) && /^\[execution=(?:error|failed)\b|^\[execution=[^\r\n\]]*?(?:terminatingError=true|nativeExit=[1-9]\d*)/imu.test(text))
        ) {
            return 'failure';
        }
        if (
            isAsyncCapable
            && !isJsonLikePayload(text)
            && (/^\[execution=running\b/imu.test(text) || /^(?:⏳\s*)?(?:已转入后台|后台任务已启动|异步任务已提交|已派发异步)/imu.test(headText))
            && !/^\[execution=completed\b/imu.test(text)
        ) {
            return 'running';
        }
        if (isForge && /^(?:⚠️\s*部分成功|\[bestEffort\s+部分跳过\])/iu.test(firstLine)) {
            return 'partial';
        }
        if (summaryEntry?.status === 'success' || hasResult) return 'success';
    }
    if (summaryEntry?.status === 'success') return 'success';
    if (hasResult) return 'success';
    return 'unknown';
}

function classifyShellCommand(scriptText) {
    const src = typeof scriptText === 'string' ? scriptText : '';
    if (!src.trim()) return { label: '命令', isTest: false };
    if (/\bnode\s+--test\b/iu.test(src)) return { label: 'node --test', isTest: true };
    if (/\b(?:npm|pnpm|yarn)\s+(?:run\s+)?test\b/iu.test(src)) return { label: 'npm test', isTest: true };
    if (/\b(?:vitest|jest)\b/iu.test(src)) return { label: 'vitest/jest', isTest: true };
    if (/\bpytest\b/iu.test(src)) return { label: 'pytest', isTest: true };
    if (/\bcargo\s+test\b/iu.test(src)) return { label: 'cargo test', isTest: true };
    if (/\bgo\s+test\b/iu.test(src)) return { label: 'go test', isTest: true };
    if (/\bcargo\s+(?:build|check|clippy)\b/iu.test(src)) return { label: 'cargo build/check', isTest: false };
    if (/\bgit\s+(status|diff|log|branch|show|rev-parse)\b/iu.test(src)) {
        const sub = /\bgit\s+(status|diff|log|branch|show|rev-parse)\b/iu.exec(src)[1].toLowerCase();
        return { label: `git ${sub}`, isTest: false };
    }
    if (/\bpm2\s+(?:status|list|restart|logs|reload)\b/iu.test(src)) return { label: 'pm2 运维', isTest: false };
    if (/\bnode\s+-e\b|\bnode\s+--input-type=module\b|\bnode\s+-\s*<</iu.test(src)) return { label: 'node 检查脚本', isTest: false };
    return { label: '脚本命令', isTest: false };
}

function extractTestCounts(text) {
    if (!text) return '';
    const receipt = FORGE_TRUTH_RECEIPT_LINE_RE.exec(text);
    if (receipt) {
        const tag = receipt[1] === 'FAKE_GREEN' ? 'FAKE_GREEN ' : '';
        return `${tag}${receipt[2]}通过/${receipt[3]}失败`;
    }
    const nodePass = /^ℹ\s+pass\s+(\d+)/mu.exec(text);
    const nodeFail = /^ℹ\s+fail\s+(\d+)/mu.exec(text);
    if (nodePass || nodeFail) {
        return `${nodePass?.[1] ?? 0}通过/${nodeFail?.[1] ?? 0}失败`;
    }
    const pytest = /(?:^|=+\s*)(\d+)\s+passed(?:,\s*(\d+)\s+failed)?/imu.exec(text);
    if (pytest) {
        return `${pytest[1]}通过/${pytest[2] ?? 0}失败`;
    }
    const cargo = /^test result:\s*(ok|FAILED)\.\s*(\d+)\s+passed;\s*(\d+)\s+failed/imu.exec(text);
    if (cargo) {
        return `${cargo[2]}通过/${cargo[3]}失败`;
    }
    return '';
}

function extractProjectForgeSummary(args, resultText, status) {
    let cmd = getSafeStringArg(args, 32, 'command');
    if (!cmd && typeof args?.code === 'string' && args.code.trim()) cmd = 'Query';
    const cmdLower = cmd.toLowerCase();
    const headText = extractProtocolHeader(resultText);
    const writeSuccess = hasForgeWriteSuccess(headText);
    const action = cmd ? `ProjectForge.${cmd}` : 'ProjectForge';

    const refs = [];
    const batchSource = /批次(?:坐标)?[：:]\s*`?(?:@[A-Za-z0-9_-]+\s*·\s*)?(b\d+)`?|^\[Query 已原子提交\]\s*@[A-Za-z0-9_-]+\s*·\s*(b\d+)|批次 `(b\d+)`/mu.exec(headText);
    const batchId = batchSource?.[1] || batchSource?.[2] || batchSource?.[3] || '';

    const paths = [];
    const singlePath = getSafeStringArg(args, 180, 'path', 'file');
    if (singlePath) paths.push(formatSafePath(singlePath, 52));
    if (Array.isArray(args?.files)) {
        for (const f of args.files) {
            if (typeof f?.path === 'string' && f.path.trim()) paths.push(formatSafePath(f.path, 52));
        }
    }
    if (typeof args?.paths === 'string' && args.paths.trim()) {
        for (const p of args.paths.split(/[\r\n,，]+/u).map(s => s.trim()).filter(Boolean)) {
            paths.push(formatSafePath(p, 52));
        }
    }
    if (!paths.length && writeSuccess) {
        const headerPath = /^##\s*✅\s*(?:已写入|已新建|已删除|已回退)\s*·\s*`?([^`\r\n（(]+?)`?\s*$/mu.exec(headText)?.[1]?.trim();
        if (headerPath && !headerPath.includes('未回传路径')) {
            paths.push(formatSafePath(headerPath, 52));
        }
    }

    const details = [];
    const outcomes = [];
    let category = 'other';
    let foldable = false;

    if (cmdLower === 'query') {
        const commitHeader = /^\[Query 已原子提交\]\s*@[A-Za-z0-9_-]+\s*·\s*(b\d+)[（(]([^）)]+)[）)]/mu.exec(headText);
        if (commitHeader) {
            category = 'write';
            const filesCount = /(\d+)\s*个文件/u.exec(commitHeader[2])?.[1];
            const diffStat = /(\+\d+\/-\d+)/u.exec(commitHeader[2])?.[1];
            outcomes.push(`直写${filesCount ? ` ${filesCount}文件` : ''}${diffStat ? ` ${diffStat}` : ''}`.trim());
            refs.push(commitHeader[1]);
        } else {
            category = 'read';
            foldable = true;
        }
    } else if (FORGE_WRITE_COMMANDS.has(cmdLower)) {
        category = 'write';
        if (batchId) refs.push(batchId);
        if (cmdLower === 'movefile' || cmdLower === 'movecode' || cmdLower === 'copycode') {
            const fromP = formatSafePath(getSafeStringArg(args, 120, 'from'), 36);
            const toP = formatSafePath(getSafeStringArg(args, 120, 'to'), 36);
            if (fromP && toP) details.push(`${fromP} → ${toP}`);
            else if (fromP) details.push(fromP);
        } else if (cmdLower === 'rollback') {
            const targetRef = getSafeStringArg(args, 24, 'batch', 'toNode') || paths[0] || '';
            if (targetRef) details.push(targetRef);
            if (args?.dryRun === true || args?.dryRun === 'true') outcomes.push('预演');
        } else if (paths.length === 1) {
            details.push(paths[0]);
        } else if (paths.length > 1) {
            details.push(`${paths.length}文件`);
        }
        const diff = /^###\s*Diff\s*\(\+(\d+)\s+-(\d+)\)/mu.exec(resultText);
        if (diff) {
            outcomes.push(`+${diff[1]}/-${diff[2]}`);
        } else {
            const multiFiles = [...headText.matchAll(/^-\s+`?([^`\r\n·]+?)`?\s*·\s*n\d+\s*·\s*\+(\d+)\/-(\d+)/gmu)];
            if (multiFiles.length) {
                const add = multiFiles.reduce((s, m) => s + Number(m[2]), 0);
                const rem = multiFiles.reduce((s, m) => s + Number(m[3]), 0);
                if (!details.length) details.push(`${multiFiles.length}文件`);
                outcomes.push(`+${add}/-${rem}`);
            }
        }
        if (!writeSuccess && /^(?:📦\s*)?已自动暂存施工草稿胶囊\s+(cap_d_[A-Za-z0-9]{6,})/mu.test(headText)) {
            const draftCap = /^(?:📦\s*)?已自动暂存施工草稿胶囊\s+(cap_d_[A-Za-z0-9]{6,})/mu.exec(headText)[1];
            outcomes.push('零写入草稿');
            refs.push(draftCap);
        }
    } else if (cmdLower === 'bash') {
        const cls = classifyShellCommand(args?.script);
        const hasTruthReceipt = FORGE_TRUTH_RECEIPT_LINE_RE.test(resultText) || FORGE_TRUTH_GATE_LINE_RE.test(resultText);
        const testCounts = (cls.isTest || hasTruthReceipt) ? extractTestCounts(resultText) : '';
        const isTest = Boolean(cls.isTest || hasTruthReceipt || testCounts);
        if (isTest) {
            category = 'test';
            details.push(cls.isTest ? cls.label : '测试');
            if (testCounts) {
                outcomes.push(testCounts);
            } else {
                const exitM = /^Bash:\s+exited\s+\(exit\s+(\d+)\)/mu.exec(headText);
                if (exitM) outcomes.push(`exit ${exitM[1]}`);
            }
        } else {
            category = 'exec';
            foldable = true;
            if (status !== 'success') {
                const exitM = /^Bash:\s+exited\s+\(exit\s+(\d+)\)/mu.exec(headText);
                if (exitM) outcomes.push(`exit ${exitM[1]}`);
            }
        }
    } else if (cmdLower === 'evalsymbol') {
        category = 'test';
        if (paths[0]) details.push(paths[0]);
        const sym = getSafeStringArg(args, 40, 'symbol');
        if (sym) details.push(sym);
        if (/\bpassed\b/i.test(headText)) outcomes.push('passed');
        else if (/\breturned\b/i.test(headText)) outcomes.push('returned');
    } else if (FORGE_READ_COMMANDS.has(cmdLower)) {
        category = 'read';
        foldable = true;
    } else if (FORGE_META_COMMANDS.has(cmdLower)) {
        category = 'meta';
        foldable = true;
    } else {
        foldable = true;
    }

    return {
        subCommand: cmd,
        action,
        target: '',
        details,
        outcome: outcomes.filter(Boolean).join(' · '),
        refs,
        category,
        projectId: '',
        paths,
        isReadOnly: category === 'read',
        isImportant: category === 'write' || category === 'test',
        foldable,
        foldKey: foldable ? action : '',
    };
}

function extractShellSummary(toolName, args, resultText, status) {
    const cmd = getSafeStringArg(args, 32, 'command', 'action');
    const isLinux = /linux/iu.test(toolName);
    const scriptText = isLinux ? args?.command : (args?.powershell || args?.powershell1 || '');
    const cls = (!cmd || /^ExecutePowerShell$|^StartInteractive$/i.test(cmd) || isLinux)
        ? classifyShellCommand(scriptText)
        : { label: cmd, isTest: false };

    const targets = [];
    const termId = getSafeStringArg(args, 16, 'terminalId', 'hostId');
    if (termId) targets.push(termId);
    if (cls.label && cls.label !== cmd) targets.push(cls.label);
    const taskArg = getSafeStringArg(args, 32, 'taskId');
    if (taskArg) targets.push(taskArg);

    const outcomes = [];
    const refs = [];
    const taskRes = /taskId[=:\s]+"?([A-Za-z0-9_-]{4,48})"?/iu.exec(resultText)?.[1];
    if (taskRes) refs.push(`task:${taskRes}`);

    const testCounts = cls.isTest ? extractTestCounts(resultText) : '';
    if (testCounts) {
        outcomes.push(testCounts);
    } else {
        const execLine = /^\[execution=[^\r\n\]]+\]/mu.exec(resultText)?.[0] || '';
        const exitM = /nativeExit=(-?\d+)/iu.exec(execLine)
            || /^exit(?:\s+code)?[=:\s]+(-?\d+)/imu.exec(extractProtocolHeader(resultText));
        if (exitM) outcomes.push(`exit ${exitM[1]}`);
    }
    const execM = /^\[execution=(completed|running|timeout|error|failed)\b/imu.exec(resultText)?.[1];
    if (execM && execM !== 'completed') outcomes.push(execM);

    const action = cmd && !isLinux ? `${toolName}.${cmd}` : toolName;
    const isReadOnly = /^(?:ListTerminals|ListBackgroundTasks|QueryBackgroundTask|QueryVisible|listHosts|listPresets|listTasks|queryTask|listTerminals)$/iu.test(cmd)
        || (status === 'success' && (cls.label === 'node 检查脚本' || /^git (?:status|diff|log|branch|show|rev-parse)$/iu.test(cls.label)));
    return {
        subCommand: cmd,
        action,
        target: targets.filter(Boolean).join(' · '),
        outcome: outcomes.filter(Boolean).join(' · '),
        refs,
        category: cls.isTest ? 'test' : (isReadOnly ? 'read' : 'exec'),
        projectId: '',
        paths: [],
        isReadOnly,
        isImportant: cls.isTest || status !== 'success',
    };
}

function extractSpecificToolSummary(toolName, args, resultText, status, hasInlineBlock) {
    const lower = toolName.toLowerCase();

    if (lower === 'projectforge') {
        return extractProjectForgeSummary(args, resultText, status);
    }

    if (lower === 'vability') {
        const getVal = getSafeStringArg(args, 36, 'get');
        const cmd = getSafeStringArg(args, 24, 'command');
        const outcomes = [];
        if (cmd.toLowerCase() === 'list') {
            const cnt = /共\s*(\d+)\s*项/u.exec(resultText)?.[1];
            if (cnt) outcomes.push(`${cnt}项`);
        }
        if (hasInlineBlock) outcomes.push('已留档');
        return {
            subCommand: getVal ? 'get' : (cmd || 'get'),
            action: getVal ? 'VAbility.get' : `VAbility.${cmd || 'list'}`,
            target: getVal || '',
            outcome: outcomes.join(' · '),
            refs: [],
            category: getVal ? 'meta' : 'read',
            projectId: '',
            paths: [],
            isReadOnly: !getVal,
            isImportant: Boolean(getVal),
        };
    }

    if (lower === 'powershellexecutor' || lower === 'linuxshellexecutor' || lower === 'serverpowershellexecutor') {
        return extractShellSummary(toolName, args, resultText, status);
    }

    if (lower === 'fileoperator' || lower === 'serverfileoperator') {
        const cmd = getSafeStringArg(args, 32, 'command', 'command1');
        const pathArg = formatSafePath(getSafeStringArg(args, 180, 'filePath', 'filePath1', 'directoryPath', 'sourcePath', 'searchPath'), 48);
        const destArg = formatSafePath(getSafeStringArg(args, 180, 'destinationPath'), 36);
        const lines = getSafeStringArg(args, 20, 'lines');
        const isWrite = /^(?:WriteFile|EditFile|AppendFile|WriteEscapedFile|ApplyDiff|UpdateHistory|CopyFile|MoveFile|RenameFile|CreateDirectory|DeleteFile|DownloadFile|CreateCanvas|EditCanvas)$/iu.test(cmd);
        const target = destArg && pathArg ? `${pathArg} → ${destArg}` : (lines && pathArg ? `${pathArg}:${lines}` : pathArg);
        return {
            subCommand: cmd,
            action: cmd ? `${toolName}.${cmd}` : toolName,
            target,
            outcome: hasInlineBlock ? '已留档' : '',
            refs: [],
            category: isWrite ? 'write' : 'read',
            projectId: '',
            paths: pathArg ? [pathArg] : [],
            isReadOnly: !isWrite,
            isImportant: isWrite,
        };
    }

    if (lower === 'codesearcher' || lower === 'localsearchcontroller') {
        const query = getSafeStringArg(args, 34, 'query');
        const searchPath = formatSafePath(getSafeStringArg(args, 160, 'search_path'), 36);
        const hits = /(?:共|命中|found)\s*(\d+)\s*(?:处|条|个|match)/iu.exec(resultText)?.[1];
        return {
            subCommand: getSafeStringArg(args, 24, 'command'),
            action: toolName,
            target: [query, searchPath].filter(Boolean).join(' · '),
            outcome: [hits ? `${hits}命中` : '', hasInlineBlock ? '已留档' : ''].filter(Boolean).join(' · '),
            refs: [],
            category: 'read',
            projectId: '',
            paths: [],
            isReadOnly: true,
            isImportant: false,
        };
    }

    if (lower === 'pluginsourceviewer' || lower === 'serverpluginsourceviewer') {
        const targetTool = getSafeStringArg(args, 36, 'targettool');
        return {
            subCommand: '',
            action: toolName,
            target: targetTool,
            outcome: hasInlineBlock ? '已留档' : '',
            refs: [],
            category: 'read',
            projectId: '',
            paths: [],
            isReadOnly: true,
            isImportant: false,
        };
    }

    if (lower === 'dailynote' || lower === 'dailynotemanager' || lower === 'dailynotesearcher') {
        const cmd = getSafeStringArg(args, 24, 'command');
        const folder = getSafeStringArg(args, 24, 'folder');
        const fileName = getSafeStringArg(args, 32, 'fileName');
        const query = getSafeStringArg(args, 32, 'query');
        const date = getSafeStringArg(args, 16, 'Date', 'date');
        const savedFile = /"fileName"\s*:\s*"([^"]{1,64})"/u.exec(resultText)?.[1];
        const isWrite = lower === 'dailynote' || /^organize$/iu.test(cmd);
        return {
            subCommand: cmd,
            action: cmd ? `${toolName}.${cmd}` : toolName,
            target: [folder, fileName || query || date].filter(Boolean).join(' · '),
            outcome: savedFile ? sanitizeInline(savedFile, 40) : '',
            refs: [],
            category: isWrite ? 'write' : 'read',
            projectId: '',
            paths: [],
            isReadOnly: !isWrite,
            isImportant: isWrite,
        };
    }

    if (lower === 'agentassistant' || lower === 'timedtaskquery' || lower === 'topicsponsor' || lower === 'agentmessage') {
        const cmd = getSafeStringArg(args, 24, 'command', 'action');
        const agent = getSafeStringArg(args, 24, 'agent_name', 'Maid', 'maid');
        const topic = getSafeStringArg(args, 32, 'topic_name', 'title');
        const taskId = getSafeStringArg(args, 32, 'task_id', 'taskId')
            || /(?:task_id|taskId|delegation_id)[=:\s"]+(\S{4,40})/iu.exec(resultText)?.[1]
            || '';
        const refs = taskId ? [`task:${sanitizeInline(taskId, 32)}`] : [];
        return {
            subCommand: cmd,
            action: cmd ? `${toolName}.${cmd}` : toolName,
            target: [agent, topic].filter(Boolean).join(' · '),
            outcome: '',
            refs,
            category: lower === 'timedtaskquery' ? 'read' : 'meta',
            projectId: '',
            paths: [],
            isReadOnly: lower === 'timedtaskquery',
            isImportant: lower !== 'timedtaskquery',
        };
    }

    if (lower === 'toolcallrecordquery' || lower === 'backendcompactionarchive') {
        const cmd = getSafeStringArg(args, 28, 'command');
        const target = [
            getSafeStringArg(args, 24, 'targetTool'),
            getSafeStringArg(args, 28, 'query', 'search', 'id'),
        ].filter(Boolean).join(' · ');
        const total = /总数[：:]\s*(\d+)|命中\s*(\d+)/u.exec(resultText);
        const count = total ? `${total[1] ?? total[2]}条` : '';
        return {
            subCommand: cmd,
            action: cmd ? `${toolName}.${cmd}` : toolName,
            target,
            outcome: [count, hasInlineBlock ? '已留档' : ''].filter(Boolean).join(' · '),
            refs: [],
            category: 'read',
            projectId: '',
            paths: [],
            isReadOnly: true,
            isImportant: false,
        };
    }

    // Generic safe fallback (allow-listed target keys only)
    const rawCmd = getSafeStringArg(args, 24, 'command', 'action', 'method', 'op');
    const shortCmd = rawCmd && !/[\s/\\:;{}[\]()]/u.test(rawCmd) ? rawCmd : '';
    const targets = [];
    for (const wanted of GENERIC_TARGET_KEYS) {
        if (targets.length >= 2) break;
        for (const [k, v] of Object.entries(args || {})) {
            const norm = stripKeySuffix(k);
            if (norm !== wanted || SENSITIVE_KEY_RE.test(norm)) continue;
            if (v === undefined || v === null || v === '') continue;
            if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') continue;
            let formatted = '';
            if (norm === 'url') formatted = formatSafeUrl(v, 40);
            else if (/path|file|from|to/i.test(norm)) formatted = formatSafePath(v, 44);
            else formatted = sanitizeInline(v, 36);
            if (formatted && !targets.includes(formatted)) {
                targets.push(formatted);
                break;
            }
        }
    }
    return {
        subCommand: shortCmd,
        action: shortCmd ? `${toolName}.${shortCmd}` : toolName,
        target: targets.join(' · '),
        outcome: hasInlineBlock ? '已留档' : '',
        refs: [],
        category: 'other',
        projectId: '',
        paths: [],
        isReadOnly: false,
        isImportant: false,
    };
}

/**
 * Deterministically summarize a single hosted tool call using its real args,
 * paired tool_result content, and server status summary entry.
 */
export function summarizeHostedCall(call, toolResult = null, summaryEntry = null, { hasInlineBlock = false, inlineBlock = null } = {}) {
    const { toolName, args } = parseCallEnvelope(call);
    const rawSubCmd = getSafeStringArg(args, 32, 'command', 'action');
    const hasResult = toolResult !== null && toolResult !== undefined;
    const rawResultText = hasResult ? flattenResultContent(toolResult.content) : '';
    const resultText = rawResultText.trim() === HOSTED_SUMMARY_PLACEHOLDER ? '' : rawResultText;
    const status = resolveCallStatus(resultText, summaryEntry, inlineBlock, hasResult, { toolName, subCommand: rawSubCmd });
    const icon = STATUS_ICONS[status] || STATUS_ICONS.unknown;

    const detail = extractSpecificToolSummary(toolName, args, resultText, status, hasInlineBlock);
    const pluginSummary = extractPluginSelfSummary(resultText);
    const refs = [...detail.refs];
    if (summaryEntry?.tcrId && !refs.includes(summaryEntry.tcrId)) {
        refs.push(summaryEntry.tcrId);
    }

    const outcomeParts = [];
    if (pluginSummary) {
        outcomeParts.push(pluginSummary);
    } else if (detail.outcome) {
        outcomeParts.push(detail.outcome);
    }

    const isShellTool = /^(?:powershellexecutor|linuxshellexecutor|serverpowershellexecutor)$/iu.test(toolName)
        || (toolName.toLowerCase() === 'projectforge' && rawSubCmd.toLowerCase() === 'bash');

    if (status === 'failure' || status === 'rejected' || status === 'timeout' || status === 'partial') {
        const statusLabel = status === 'rejected' ? '已拒绝'
            : status === 'timeout' ? '超时'
            : status === 'partial' ? '需核验'
            : '失败';
        if (!outcomeParts.some(p => p.includes(statusLabel) || p.includes('FAKE_GREEN') || /\/[1-9]\d*失败/u.test(p))) {
            outcomeParts.push(statusLabel);
        }
        const errHint = extractErrorSnippet(resultText, { isShell: isShellTool });
        if (errHint && !outcomeParts.some(p => p.includes(errHint))) {
            outcomeParts.push(errHint);
        }
    } else if (status === 'running') {
        if (!outcomeParts.some(p => /运行|后台|running/i.test(p))) outcomeParts.push('后台运行中');
    } else if (status === 'cancelled') {
        outcomeParts.push('已取消');
    } else if (status === 'skipped') {
        outcomeParts.push('已跳过');
    } else if (status === 'unknown') {
        outcomeParts.push('无回执');
    }

    const head = detail.target ? `${detail.action}(${detail.target})` : detail.action;
    const detailParts = Array.isArray(detail.details) ? detail.details : [];
    const tailParts = [...detailParts, ...outcomeParts, ...refs].filter(Boolean);
    const line = tailParts.length ? `${icon} ${head} · ${tailParts.join(' · ')}` : `${icon} ${head}`;

    return {
        toolName,
        subCommand: detail.subCommand,
        category: detail.category,
        status,
        icon,
        action: detail.action,
        target: detail.target,
        outcome: outcomeParts.join(' · '),
        refs,
        line,
        projectId: detail.projectId,
        paths: detail.paths,
        isReadOnly: detail.isReadOnly && status === 'success',
        isImportant: detail.isImportant || status !== 'success',
        hasInlineBlock: Boolean(hasInlineBlock),
        foldable: Boolean(detail.foldable) && status === 'success' && !pluginSummary,
        foldKey: detail.foldKey || '',
    };
}

/**
 * Summarize one hosted FC turn (calls + paired results + raw receipt).
 * Returns structured action items plus any explicit `ink` inline blocks to keep external.
 */
export function summarizeHostedTurn({ tool_calls, tool_results, receipt, skipCallIds = null, keepExplicitInlineOnly = false }) {
    const calls = Array.isArray(tool_calls) ? tool_calls : [];
    const results = Array.isArray(tool_results) ? tool_results : [];
    const byId = new Map();
    for (const item of results) {
        if (item && typeof item.tool_call_id === 'string' && item.tool_call_id && !byId.has(item.tool_call_id)) {
            byId.set(item.tool_call_id, item);
        }
    }

    const inspected = inspectReceiptBatch(receipt);
    const consumedSummary = new Set();
    const consumedInline = new Set();
    const items = [];
    const matchedExplicitInline = [];

    for (const call of calls) {
        const { toolName, args } = parseCallEnvelope(call);
        const lower = toolName.toLowerCase();
        const tr = call?.id ? (byId.get(call.id) ?? null) : null;

        const sumIdx = inspected.summaryEntries.findIndex((entry, idx) =>
            !consumedSummary.has(idx) && String(entry.toolName || '').trim().toLowerCase() === lower);
        const summaryEntry = sumIdx >= 0 ? inspected.summaryEntries[sumIdx] : null;
        if (sumIdx >= 0) consumedSummary.add(sumIdx);

        const inlIdx = inspected.inlineBlocks.findIndex((blk, idx) =>
            !consumedInline.has(idx) && String(blk.toolName || '').trim().toLowerCase() === lower);
        const inlineBlock = inlIdx >= 0 ? inspected.inlineBlocks[inlIdx] : null;
        if (inlIdx >= 0) consumedInline.add(inlIdx);
        const visibleInline = inlineBlock && !inlineBlock.hidden ? inlineBlock : null;

        // Advance positional consumption for natively retained calls in a mixed batch, then omit them from the action summary.
        if (skipCallIds && call?.id && skipCallIds.has(call.id)) {
            continue;
        }

        const isExplicitInk = call?.function?.name !== 'vcptools'
            || !args?.tool_name
            || (typeof args.ink === 'string' && args.ink.trim() === 'mark_history');
        if (visibleInline && isExplicitInk) {
            matchedExplicitInline.push(visibleInline.rawBlock);
        }

        const trText = tr ? flattenResultContent(tr.content).trim() : '';
        const usableInline = (!keepExplicitInlineOnly || isExplicitInk) ? visibleInline : null;
        const effectiveTr = (tr && trText === HOSTED_SUMMARY_PLACEHOLDER)
            ? (usableInline ? { ...tr, content: usableInline.body } : { ...tr, content: '' })
            : (tr || (usableInline ? { tool_call_id: call?.id || '', content: usableInline.body } : null));

        items.push(summarizeHostedCall(call, effectiveTr, summaryEntry, {
            hasInlineBlock: Boolean(usableInline),
            inlineBlock: usableInline,
        }));
    }

    const inlineBlocks = keepExplicitInlineOnly
        ? matchedExplicitInline
        : inspected.inlineBlocks.filter(b => !b.hidden).map(b => b.rawBlock);
    return {
        timestamp: inspected.timestamp,
        shortTime: formatShortTimestamp(inspected.timestamp),
        items,
        inlineBlocks,
    };
}

function foldAdjacentItems(items) {
    const entries = [];
    for (const item of items) {
        if (item.foldable && item.status === 'success' && item.foldKey) {
            const prev = entries.at(-1);
            if (prev && prev.type === 'fold' && prev.foldKey === item.foldKey) {
                prev.count += 1;
                continue;
            }
            entries.push({
                type: 'fold',
                foldKey: item.foldKey,
                icon: item.icon,
                label: item.action,
                count: 1,
                firstLine: item.line,
            });
            continue;
        }
        entries.push({ type: 'single', item });
    }
    return entries;
}

function renderFoldedEntries(entries) {
    return entries.map(entry => {
        if (entry.type === 'single') return entry.item.line;
        return entry.count > 1 ? `${entry.icon} ${entry.label} ×${entry.count}` : entry.firstLine;
    });
}

function aggregateReadOnlyItems(items) {
    const entries = foldAdjacentItems(items);
    const result = [];
    const readBuckets = new Map();

    for (const entry of entries) {
        if (entry.type === 'fold') {
            result.push({ type: 'line', line: entry.count > 1 ? `${entry.icon} ${entry.label} ×${entry.count}` : entry.firstLine });
            continue;
        }
        const item = entry.item;
        if (!item.isReadOnly || item.toolName.toLowerCase() === 'projectforge') {
            result.push({ type: 'line', line: item.line });
            continue;
        }
        const key = `${item.toolName.toLowerCase()}|${item.projectId || ''}`;
        let bucket = readBuckets.get(key);
        if (!bucket) {
            bucket = {
                toolName: item.toolName,
                projectId: item.projectId,
                count: 0,
                firstLine: item.line,
                paths: new Set(),
            };
            readBuckets.set(key, bucket);
            result.push({ type: 'bucket', key });
        }
        bucket.count += 1;
        for (const p of item.paths || []) {
            if (p) bucket.paths.add(p);
        }
    }

    return result.map(entry => {
        if (entry.type === 'line') return entry.line;
        const b = readBuckets.get(entry.key);
        if (b.count === 1) return b.firstLine;
        const scope = b.projectId ? `${b.toolName}(${b.projectId})` : b.toolName;
        const pathNote = b.paths.size > 0 ? `，读 ${b.paths.size} 文件` : '';
        return `✓ ${scope}：只读调查 ×${b.count}${pathNote}`;
    });
}

function fitLinesToBudget(lines, header, footer, maxChars) {
    const overhead = header.length + footer.length + 2;
    const bodyBudget = Math.max(120, maxChars - overhead);
    const kept = [];
    let used = 0;
    let omitted = 0;
    for (let i = 0; i < lines.length; i += 1) {
        const line = clipUtf16(lines[i], Math.min(220, bodyBudget));
        const nextCost = (kept.length ? 1 : 0) + line.length;
        if (used + nextCost <= bodyBudget - 24) {
            kept.push(line);
            used += nextCost;
        } else {
            omitted = lines.length - i;
            break;
        }
    }
    if (omitted > 0) {
        kept.push(`…（其余 ${omitted} 项已按预算折叠）`);
    }
    return `${header}\n${kept.join('\n')}\n${footer}`;
}

/**
 * Format one or more uninterrupted recent batches as an assistant-owned compact action block.
 */
export function formatRecentActionBlock(turnSummaries, { maxChars = DEFAULT_RECENT_BATCH_MAX_CHARS } = {}) {
    const list = Array.isArray(turnSummaries) ? turnSummaries : [turnSummaries];
    const allItems = list.flatMap(t => (Array.isArray(t?.items) ? t.items : []));
    if (!allItems.length) return '';
    const header = `${ACTION_SUMMARY_START_PREFIX}]`;
    const footer = ACTION_SUMMARY_END_MARKER;
    const foldedLines = renderFoldedEntries(foldAdjacentItems(allItems));
    const full = `${header}\n${foldedLines.join('\n')}\n${footer}`;
    if (full.length <= maxChars) return full;

    // Under budget pressure, collapse non-ProjectForge read-only noise while preserving writes/tests/failures.
    const compactedLines = aggregateReadOnlyItems(allItems);
    const compacted = `${header}\n${compactedLines.join('\n')}\n${footer}`;
    if (compacted.length <= maxChars) return compacted;
    return fitLinesToBudget(compactedLines, header, footer, maxChars);
}

/**
 * Format one or more batches of a distant historical assistant bubble into a
 * crystallized state block (preserving adjacent ProjectForge folds, writes/tests/failures).
 */
export function formatDistantActionBlock(turnSummaries, { maxChars = DEFAULT_DISTANT_MSG_MAX_CHARS } = {}) {
    const list = Array.isArray(turnSummaries) ? turnSummaries : [turnSummaries];
    const allItems = list.flatMap(t => (Array.isArray(t?.items) ? t.items : []));
    if (!allItems.length) return '';
    const header = `${ACTION_SUMMARY_START_PREFIX} · 远期结晶]`;
    const footer = ACTION_SUMMARY_END_MARKER;
    const lines = aggregateReadOnlyItems(allItems);
    const full = `${header}\n${lines.join('\n')}\n${footer}`;
    if (full.length <= maxChars) return full;

    // Prioritize non-success, writes, tests, VAbility loads, and folded counts.
    const tier1 = [];
    const tier2 = [];
    const tier3 = [];
    for (const line of lines) {
        if (/^[✗⊘⏱⏳⚠]/u.test(line) || /\bb\d+\b|直写|EditCode|CreateFile|RemoveFile|MoveFile|MoveCode|CopyCode|Rollback|VAbility\.get/u.test(line)) {
            tier1.push(line);
        } else if (/通过\/\d+失败|EvalSymbol|只读调查 ×|×\d+$/u.test(line)) {
            tier2.push(line);
        } else {
            tier3.push(line);
        }
    }
    return fitLinesToBudget([...tier1, ...tier2, ...tier3], header, footer, maxChars);
}

/**
 * Build an external user-role receipt message containing ONLY explicit `ink` inline blocks
 * (never leaking raw external untrusted output into assistant speech).
 */
export function formatExternalInlineReceiptBatch(inlineBlocks, timestamp = '') {
    if (!Array.isArray(inlineBlocks) || !inlineBlocks.length) return '';
    const tag = timestamp || 'ink';
    return `<<<[VCP_TOOL_BATCH_START:${tag}]>>>\n\n${inlineBlocks.join('\n\n')}\n\n<<<[VCP_TOOL_BATCH_END:${tag}]>>>`;
}
