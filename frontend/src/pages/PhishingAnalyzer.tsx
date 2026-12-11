import { useState } from 'react';
import { Mail, Shield, AlertTriangle, CheckCircle } from 'lucide-react';
import * as api from '../api';
import type { PhishingResult } from '../types';

const SAMPLE_HEADERS = `From: hr-update@hr-benefits-update.com
To: employee@company.com
Subject: Urgent: Benefits Enrollment Deadline Tomorrow
Date: Fri, 15 Nov 2024 08:00:00 +0000
X-Mailer: PHPMailer
SPF=fail DKIM=fail
Attachment: Benefits_Form_2024.xlsm`;

const SAMPLE_BODY = `Dear Employee,

Your benefits enrollment deadline is TOMORROW. Failure to act immediately will result in loss of all health coverage.

Please download and complete the attached form urgently:
  Benefits_Form_2024.xlsm

If you have issues, visit: https://hr-benefits-update.com/verify-now

This is your LAST CHANCE to enroll. Act now to avoid suspension of benefits.

HR Department`;

export default function PhishingAnalyzer() {
  const [headers, setHeaders] = useState('');
  const [body, setBody] = useState('');
  const [result, setResult] = useState<PhishingResult | null>(null);
  const [loading, setLoading] = useState(false);

  const analyze = async () => {
    if (!headers.trim() && !body.trim()) return;
    setLoading(true);
    try {
      const res = await api.analyzePhishing(headers, body);
      setResult(res);
    } catch { /* empty */ }
    setLoading(false);
  };

  const loadSample = () => {
    setHeaders(SAMPLE_HEADERS);
    setBody(SAMPLE_BODY);
    setResult(null);
  };

  const verdictStyle = (v: string) => {
    if (v === 'malicious') return { bg: 'bg-red-600/10 border-red-700/30', text: 'text-red-800 dark:text-red-400', icon: AlertTriangle };
    if (v === 'suspicious') return { bg: 'bg-amber-600/15 border-amber-700/30', text: 'text-amber-900 dark:text-amber-300', icon: AlertTriangle };
    return { bg: 'bg-green-700/10 border-green-700/30', text: 'text-green-800 dark:text-green-400', icon: CheckCircle };
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      <div>
        <h1 className="text-2xl font-bold text-brown-900 dark:text-beige-100">Phishing Analyzer</h1>
        <p className="text-sm text-brown-600 dark:text-brown-300">Paste email headers and body for automated phishing triage</p>
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Input */}
        <div className="space-y-4">
          <div className="card">
            <div className="flex items-center justify-between mb-3">
              <h3 className="font-semibold flex items-center gap-2"><Mail size={16} className="text-accent dark:text-brown-300" /> Email Headers</h3>
              <button onClick={loadSample} className="text-xs text-accent dark:text-brown-300 hover:underline font-medium">Load sample email</button>
            </div>
            <textarea
              value={headers}
              onChange={e => setHeaders(e.target.value)}
              placeholder="Paste email headers here (From, To, SPF, DKIM, etc.)"
              rows={6}
              className="input font-mono text-xs"
            />
          </div>
          <div className="card">
            <h3 className="font-semibold mb-3">Email Body</h3>
            <textarea
              value={body}
              onChange={e => setBody(e.target.value)}
              placeholder="Paste email body here..."
              rows={8}
              className="input text-sm"
            />
          </div>
          <button onClick={analyze} disabled={loading} className="btn btn-primary w-full">
            {loading ? <span className="w-4 h-4 border-2 border-beige-50 border-t-transparent rounded-full animate-spin" /> : <Shield size={16} />}
            Analyze Email
          </button>
        </div>

        {/* Result */}
        <div>
          {result ? (
            <div className="space-y-4 animate-fadeIn">
              {/* Verdict */}
              {(() => {
                const vs = verdictStyle(result.verdict);
                const Icon = vs.icon;
                return (
                  <div className={`card ${vs.bg}`}>
                    <div className="flex items-center gap-3">
                      <Icon size={32} className={vs.text} />
                      <div>
                        <div className={`text-2xl font-bold ${vs.text} uppercase`}>{result.verdict}</div>
                        <div className="text-sm text-brown-600 dark:text-brown-300">Confidence: {result.confidence}%</div>
                      </div>
                    </div>
                    <p className="mt-3 text-sm text-brown-800 dark:text-beige-200">{result.recommendation}</p>
                  </div>
                );
              })()}

              {/* Indicators */}
              <div className="card">
                <h3 className="font-semibold mb-3">Indicators Found</h3>
                {result.indicators.length === 0 ? (
                  <p className="text-brown-600 text-sm">No suspicious indicators detected.</p>
                ) : (
                  <div className="space-y-2">
                    {result.indicators.map((ind, i) => {
                      const badge = ind.severity === 'high' ? 'badge-high' : ind.severity === 'medium' ? 'badge-medium' : 'badge-low';
                      return (
                        <div key={i} className="card-compact bg-beige-100 dark:bg-brown-800 p-3 flex items-start gap-3">
                          <span className={`badge ${badge} shrink-0 mt-0.5`}>{ind.severity}</span>
                          <div>
                            <div className="font-medium text-sm text-brown-900 dark:text-beige-100">{ind.type}</div>
                            <div className="text-xs text-brown-600 dark:text-brown-300">{ind.detail}</div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="card flex flex-col items-center justify-center py-16 text-center">
              <Mail size={48} className="text-brown-400 mb-4" />
              <h3 className="text-lg font-medium text-brown-700 dark:text-beige-200">Paste an email and click Analyze</h3>
              <p className="text-sm text-brown-500 dark:text-brown-300 mt-1">Or load the sample phishing email to see it in action</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
