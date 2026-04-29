// vscode-extension/extension.js
// Fixed: commands registered, onReady awaited, client-side code action provider added

const { workspace, window } = require('vscode');
const { LanguageClient, TransportKind } = require('vscode-languageclient/node');
const path = require('path');
const fs   = require('fs');

let client;
let outputChannel;

// ── Find correct Python executable ────────────────────────────────────────────
// Priority: settings → Windows venv → Mac/Linux venv → system python
function getPythonPath(extensionPath) {
    const projectRoot  = path.join(extensionPath, '..');
    const config       = workspace.getConfiguration('securityAgent');
    const settingsPath = config.get('pythonPath', '');

    if (settingsPath && settingsPath !== 'python' && fs.existsSync(settingsPath)) {
        return settingsPath;
    }

    const windowsVenv = path.join(projectRoot, '.venv', 'Scripts', 'python.exe');
    if (fs.existsSync(windowsVenv)) return windowsVenv;

    const unixVenv = path.join(projectRoot, '.venv', 'bin', 'python');
    if (fs.existsSync(unixVenv)) return unixVenv;

    return 'python';
}

// ── Backend health check ───────────────────────────────────────────────────────
async function checkBackend(url) {
    try {
        const http = require('http');
        return new Promise((resolve) => {
            const req = http.get(`${url}/health`, (res) => {
                resolve(res.statusCode === 200);
            });
            req.on('error', () => resolve(false));
            req.setTimeout(2000, () => { req.destroy(); resolve(false); });
        });
    } catch {
        return false;
    }
}

// ── Call /suggest endpoint from extension side ─────────────────────────────────
// Used by client-side code action commands
async function callSuggest(code, filename, issueType, mode) {
    const http        = require('http');
    const config      = workspace.getConfiguration('securityAgent');
    const backendUrl  = config.get('backendUrl', 'http://localhost:8765');
    const host        = backendUrl.replace('http://', '').split(':')[0];
    const port        = parseInt(backendUrl.split(':')[2] || '8765');

    const body = JSON.stringify({
        code:     code,
        filename: filename,
        issue:    { issue_type: issueType, severity: 'high' },
        mode:     mode || 'senior'
    });

    return new Promise((resolve, reject) => {
        const req = http.request(
            { host, port, path: '/suggest', method: 'POST',
              headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
            },
            (res) => {
                let data = '';
                res.on('data', chunk => data += chunk);
                res.on('end', () => {
                    try { resolve(JSON.parse(data)); }
                    catch (e) { reject(new Error('Invalid JSON from /suggest')); }
                });
            }
        );
        req.on('error', reject);
        req.setTimeout(60000, () => { req.destroy(); reject(new Error('Suggest timed out')); });
        req.write(body);
        req.end();
    });
}

// ── Main activate function ─────────────────────────────────────────────────────
async function activate(context) {
    const vscode = require('vscode');

    outputChannel = window.createOutputChannel('Security Agent');
    outputChannel.appendLine('[security-agent] Extension activating...');

    const projectRoot = path.join(context.extensionPath, '..');
    const pythonPath  = getPythonPath(context.extensionPath);
    const serverPath  = path.join(projectRoot, 'lsp', 'server.py');

    outputChannel.appendLine(`[security-agent] Project root : ${projectRoot}`);
    outputChannel.appendLine(`[security-agent] Python path  : ${pythonPath}`);
    outputChannel.appendLine(`[security-agent] LSP server   : ${serverPath}`);

    // Validate paths
    if (pythonPath !== 'python' && !fs.existsSync(pythonPath)) {
        const msg = `Security Agent: Python not found at ${pythonPath}`;
        window.showErrorMessage(msg);
        outputChannel.appendLine(`[ERROR] ${msg}`);
        return;
    }
    if (!fs.existsSync(serverPath)) {
        const msg = `Security Agent: lsp/server.py not found at ${serverPath}`;
        window.showErrorMessage(msg);
        outputChannel.appendLine(`[ERROR] ${msg}`);
        return;
    }

    outputChannel.appendLine('[security-agent] Paths OK');

    // Backend check
    const config     = workspace.getConfiguration('securityAgent');
    const backendUrl = config.get('backendUrl', 'http://localhost:8765');
    const backendUp  = await checkBackend(backendUrl);

    if (backendUp) {
        outputChannel.appendLine(`[security-agent] ✅ Backend at ${backendUrl}`);
    } else {
        outputChannel.appendLine(`[security-agent] ⚠️  Backend NOT running at ${backendUrl}`);
        window.showWarningMessage(
            'Security Agent: Backend not running. Run: uvicorn backend.main:app --port 8765',
            'Dismiss'
        );
    }

    // Server options
    const serverOptions = {
        run: {
            command:   pythonPath,
            args:      [serverPath],
            transport: TransportKind.stdio,
            options: {
                env: {
                    ...process.env,
                    PYTHONPATH:          projectRoot,
                    SECURITY_AGENT_ROOT: projectRoot,
                }
            }
        },
        debug: {
            command:   pythonPath,
            args:      [serverPath],
            transport: TransportKind.stdio,
            options: {
                env: {
                    ...process.env,
                    PYTHONPATH:           projectRoot,
                    SECURITY_AGENT_ROOT:  projectRoot,
                    SECURITY_AGENT_DEBUG: '1',
                }
            }
        }
    };

    // Client options
    const clientOptions = {
        documentSelector: [
            { scheme: 'file', language: 'python'     },
            { scheme: 'file', language: 'javascript'  },
            { scheme: 'file', language: 'typescript'  },
            { scheme: 'file', language: 'java'        },
            { scheme: 'file', language: 'go'          },
            { scheme: 'file', language: 'yaml'        },
            { scheme: 'file', language: 'json'        },
            { scheme: 'file', language: 'env'         },
            { scheme: 'file', language: 'properties'  },
            { scheme: 'file', pattern: '**/.env*'     },
            { scheme: 'file', pattern: '**/*.yml'     },
            { scheme: 'file', pattern: '**/*.yaml'    },
            { scheme: 'file', pattern: '**/*.json'    }
        ],
        synchronize: {
            fileEvents: workspace.createFileSystemWatcher('**/.env')
        },
        outputChannel:      outputChannel,
        traceOutputChannel: outputChannel,
    };

    // Create client
    client = new LanguageClient(
        'security-agent',
        'Security Agent',
        serverOptions,
        clientOptions
    );

    client.onDidChangeState((event) => {
        outputChannel.appendLine(
            `[security-agent] State: ${event.oldState} → ${event.newState}`
        );
    });

    // Start client
    try {
        await client.start();
        outputChannel.appendLine('[security-agent] LSP client started');
    } catch (err) {
        outputChannel.appendLine(`[ERROR] LSP failed to start: ${err.message}`);
        window.showErrorMessage(`Security Agent failed to start: ${err.message}`);
        return;
    }

    // ── Bug Fix 3+4: Register commands AFTER client.start() ───────────────────
    // These must exist or VS Code silently drops lightbulb clicks.
    // They forward execution to the LSP server via workspace/executeCommand.
    const { commands } = require('vscode');

    // ── Command: Show output panel ─────────────────────────────────────────────
    context.subscriptions.push(
        commands.registerCommand('securityAgent.showOutput', () => {
            outputChannel.show();
        })
    );

    // ── Command: Expert review — forward to LSP server ─────────────────────────
    context.subscriptions.push(
        commands.registerCommand('security.expert_review', async (uri) => {
            outputChannel.appendLine(`[security-agent] Expert review requested: ${uri}`);
            try {
                await client.sendRequest('workspace/executeCommand', {
                    command:   'security.expert_review',
                    arguments: [uri]
                });
            } catch (err) {
                outputChannel.appendLine(`[ERROR] expert_review: ${err.message}`);
                window.showErrorMessage(`Expert review failed: ${err.message}`);
            }
        })
    );

    // ── Command: Expert fix — forward to LSP server ────────────────────────────
    context.subscriptions.push(
        commands.registerCommand('security.expert_fix', async (uri, issueType, lineNum) => {
            outputChannel.appendLine(
                `[security-agent] Expert fix: ${issueType} line ${lineNum}`
            );
            try {
                await client.sendRequest('workspace/executeCommand', {
                    command:   'security.expert_fix',
                    arguments: [uri, issueType, lineNum]
                });
            } catch (err) {
                outputChannel.appendLine(`[ERROR] expert_fix: ${err.message}`);
                window.showErrorMessage(`Expert fix failed: ${err.message}`);
            }
        })
    );

    // ── Command: Explain issue — forward to LSP server ─────────────────────────
    context.subscriptions.push(
        commands.registerCommand('security.explain_issue', async (uri, issueType, lineNum) => {
            outputChannel.appendLine(
                `[security-agent] Explain: ${issueType} line ${lineNum}`
            );
            try {
                await client.sendRequest('workspace/executeCommand', {
                    command:   'security.explain_issue',
                    arguments: [uri, issueType, lineNum]
                });
            } catch (err) {
                outputChannel.appendLine(`[ERROR] explain_issue: ${err.message}`);
                window.showErrorMessage(`Explain failed: ${err.message}`);
            }
        })
    );

    outputChannel.appendLine('[security-agent] Commands registered');

    // ── Bug Fix 5: Client-side code action provider ────────────────────────────
    // This guarantees the lightbulb appears even if LSP code action registration
    // doesn't propagate correctly. Runs entirely in VS Code — no LSP roundtrip.
    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider(
            [
                { scheme: 'file', language: 'python'     },
                { scheme: 'file', language: 'javascript'  },
                { scheme: 'file', language: 'typescript'  },
                { scheme: 'file', language: 'java'        },
                { scheme: 'file', language: 'go'          },
                { scheme: 'file', language: 'yaml'        },
                { scheme: 'file', language: 'json'        },
                { scheme: 'file', language: 'env'         },
                { scheme: 'file', language: 'properties'  },
                { scheme: 'file', pattern: '**/.env*'     },
                { scheme: 'file', pattern: '**/*.yml'     },
                { scheme: 'file', pattern: '**/*.yaml'    },
                { scheme: 'file', pattern: '**/*.json'    }
            ],
            {
                provideCodeActions(document, range, context) {
                    // Only activate when Security Agent diagnostics are present
                    const secDiags = context.diagnostics.filter(
                        d => d.source === 'Security Agent'
                    );
                    if (secDiags.length === 0) return [];

                    const uri     = document.uri.toString();
                    const actions = [];

                    for (const diag of secDiags) {
                        const issueType = typeof diag.code === 'string'
                            ? diag.code
                            : 'secret';
                        const lineNum = diag.range.start.line;

                        // Expert Fix (preferred = lightbulb appears automatically)
                        const fixAction = new vscode.CodeAction(
                            `✨  Expert Fix: ${issueType}`,
                            vscode.CodeActionKind.QuickFix
                        );
                        fixAction.command = {
                            command:   'security.expert_fix',
                            title:     'Expert Fix',
                            arguments: [uri, issueType, lineNum]
                        };
                        fixAction.diagnostics = [diag];
                        fixAction.isPreferred = true;   // ← forces lightbulb icon
                        actions.push(fixAction);

                        // Explain
                        const explainAction = new vscode.CodeAction(
                            `📖  Explain: Why is ${issueType} dangerous?`,
                            vscode.CodeActionKind.QuickFix
                        );
                        explainAction.command = {
                            command:   'security.explain_issue',
                            title:     'Explain Issue',
                            arguments: [uri, issueType, lineNum]
                        };
                        explainAction.diagnostics = [diag];
                        actions.push(explainAction);
                    }

                    // Full file review — always shown when any diagnostic exists
                    const reviewAction = new vscode.CodeAction(
                        '🕵️  Security Expert: Full File Review',
                        vscode.CodeActionKind.RefactorRewrite
                    );
                    reviewAction.command = {
                        command:   'security.expert_review',
                        title:     'Expert Review',
                        arguments: [document.uri.toString()]
                    };
                    actions.push(reviewAction);

                    return actions;
                }
            },
            {
                providedCodeActionKinds: [
                    vscode.CodeActionKind.QuickFix,
                    vscode.CodeActionKind.RefactorRewrite,
                ]
            }
        )
    );

    outputChannel.appendLine('[security-agent] Code action provider registered');

    // Status bar
    const statusBar   = window.createStatusBarItem();
    statusBar.text    = '$(shield) Security Agent';
    statusBar.tooltip = `Security Agent active\nBackend: ${backendUrl}\nPython: ${pythonPath}\nClick to open output`;
    statusBar.command = 'securityAgent.showOutput';
    statusBar.show();
    context.subscriptions.push(statusBar);

    outputChannel.appendLine('[security-agent] ✅ Fully ready');
}

// ── Deactivate ─────────────────────────────────────────────────────────────────
async function deactivate() {
    if (outputChannel) outputChannel.appendLine('[security-agent] Deactivating...');
    if (client) await client.stop();
}

module.exports = { activate, deactivate };