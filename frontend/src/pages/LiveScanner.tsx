import React, { useState } from 'react';
import { ArrowDown, Shield, Server, Eye, FileCode, CheckCircle, HelpCircle, Activity, Globe } from 'lucide-react';
import { AnalysisResult } from '../types/analysis';

interface LiveScannerProps {
  onStartDemoScan: (url: string) => void;
}

export default function LiveScanner({ onStartDemoScan }: LiveScannerProps) {
  const [liveUrlInput, setLiveUrlInput] = useState('');
  const [showDisclaimer, setShowDisclaimer] = useState(false);

  const handleLiveScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (liveUrlInput.trim()) {
      setShowDisclaimer(true);
    }
  };

  const steps = [
    { title: "URL INPUT", icon: Globe, desc: "Domain entered into PhishGuard" },
    { title: "URL ANALYSIS", icon: Activity, desc: "Check dots, hyphens, length, subdomains, & SSL" },
    { title: "WEBSITE FETCH", icon: Server, desc: "Execute local secure sandbox request (Requires active crawler)" },
    { title: "HTML ANALYSIS", icon: FileCode, desc: "BeautifulSoup parsing & TF-IDF structural cosine comparison" },
    { title: "SCREENSHOT ANALYSIS", icon: Eye, desc: "Pillow layout normalization & RMSE similarity comparison" },
    { title: "BRAND MATCHING", icon: Shield, desc: "Find closest structural legitimate reference target" },
    { title: "RISK ENGINE", icon: CheckCircle, desc: "Evaluate final combined weighted score & threat levels" }
  ];

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold uppercase tracking-widest text-zinc-300">
          Live Website Scanner
        </h1>
        <p className="text-xs text-zinc-500">
          Visual orchestration flow of the PhishGuard AI detection pipeline.
        </p>
      </div>

      <div className="grid md:grid-cols-3 gap-6">
        {/* Input panel */}
        <div className="md:col-span-1 space-y-4">
          <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-400">Scan Orchestration</h3>
            <p className="text-[10px] text-zinc-400 leading-relaxed">
              Submit any public URL to execute the multi-layered analysis pipeline.
            </p>

            <form onSubmit={handleLiveScanSubmit} className="space-y-2">
              <input
                type="text"
                value={liveUrlInput}
                onChange={(e) => setLiveUrlInput(e.target.value)}
                placeholder="https://live-website.com..."
                className="w-full bg-zinc-950/60 border border-zinc-800 focus:border-cyan-500/50 rounded-lg px-3 py-2 text-xs text-zinc-200 focus:outline-none focus:ring-0 placeholder-zinc-700"
              />
              <button
                type="submit"
                className="w-full py-2 bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 font-bold rounded-lg text-[10px] uppercase tracking-wider transition text-zinc-300"
              >
                Start Live Scan
              </button>
            </form>

            <div className="border-t border-zinc-900 pt-4 space-y-2">
              <div className="flex justify-between items-center text-[10px]">
                <span className="text-zinc-500 font-medium">Crawler Status:</span>
                <span className="px-1.5 py-0.5 rounded bg-amber-950/30 text-amber-500 border border-amber-900/40 uppercase font-mono font-bold">
                  Prototype Mode
                </span>
              </div>
              <p className="text-[9px] text-zinc-500 leading-relaxed">
                Currently running in offline sandbox environment. Live HTTP fetching and visual rendering layers are disabled to prevent credential risks.
              </p>
            </div>

            <button
              onClick={() => onStartDemoScan("http://secure-google-login-verification.com/login.html")}
              className="w-full py-2 bg-gradient-to-r from-cyan-500 to-cyan-600 hover:from-cyan-400 hover:to-cyan-500 text-black font-bold rounded-lg text-[10px] uppercase tracking-wider transition shadow-md"
            >
              Try Demo Scan
            </button>
          </div>

          {/* Live Crawler Disclaimer Box */}
          {showDisclaimer && (
            <div className="p-4 rounded-xl border border-amber-500/20 bg-amber-950/10 text-amber-400 text-[10px] leading-relaxed space-y-2">
              <div className="flex items-center gap-1 font-bold uppercase tracking-wider">
                <HelpCircle className="w-4 h-4 flex-shrink-0" /> Prototype Mode Restriction
              </div>
              <p>
                Live crawler integration is not connected in this sandbox environment. 
                Custom URLs will only evaluate URL-level heuristics and will not run HTML or visual similarities.
              </p>
              <button
                onClick={() => {
                  onStartDemoScan(liveUrlInput);
                  setShowDisclaimer(false);
                }}
                className="text-cyan-400 hover:underline font-bold"
              >
                Analyze URL with heuristics anyway →
              </button>
            </div>
          )}
        </div>

        {/* Visual Pipeline Flowchart */}
        <div className="md:col-span-2 p-6 rounded-xl glass-card border border-zinc-800/80 flex flex-col items-center space-y-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-400 self-start">Pipeline Diagram</h3>
          
          <div className="w-full space-y-2 flex flex-col items-center">
            {steps.map((step, idx) => {
              const StepIcon = step.icon;
              return (
                <React.Fragment key={idx}>
                  {/* Step Box */}
                  <div className="w-full max-w-sm p-3 rounded-lg bg-zinc-900/60 border border-zinc-800 flex items-center gap-4 hover:border-cyan-500/10 transition">
                    <div className="w-8 h-8 rounded-lg bg-zinc-950 border border-zinc-800 flex items-center justify-center flex-shrink-0">
                      <StepIcon className="w-4 h-4 text-cyan-400" />
                    </div>
                    <div>
                      <div className="text-[10px] font-bold text-zinc-400 tracking-wider">{step.title}</div>
                      <div className="text-[9px] text-zinc-500">{step.desc}</div>
                    </div>
                  </div>
                  {/* Connection Arrow */}
                  {idx < steps.length - 1 && (
                    <ArrowDown className="w-3.5 h-3.5 text-zinc-700" />
                  )}
                </React.Fragment>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
