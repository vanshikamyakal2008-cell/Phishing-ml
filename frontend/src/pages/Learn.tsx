import React from 'react';
import { HelpCircle, Terminal, Eye, FileCode, CheckCircle, Lock, ShieldAlert } from 'lucide-react';

export default function Learn() {
  const topics = [
    {
      title: "What is Phishing?",
      desc: "Phishing is a social engineering attack where criminals build duplicate mock layouts of legitimate websites (like bank login gateways, email providers, or cloud accounts) to deceive users into disclosing authentication credentials or secrets."
    },
    {
      title: "Why Blacklists Fail",
      desc: "Traditional security tools rely on static domain reputation feeds or blacklists. However, 85% of malicious phishing links are ephemeral, lasting less than 24 hours. Reactive blacklists cannot protect against zero-day phishing websites. AI is required to analyze pages in real-time on access."
    },
    {
      title: "How Attackers Imitate Brands",
      desc: "Phishers use brand elements (logos, layout positions, fonts, forms) to trick the user's brain into feeling safe. Often, they combine these with confusing domain name techniques (e.g. typosquatting or homograph tricks) to bypass basic checks."
    }
  ];

  const modules = [
    {
      title: "URL Heuristic Signatures",
      icon: Terminal,
      desc: "Analyzes lexical properties: URL length, hyphens/dots counts, subdomain nesting, and brand mismatches (e.g., contains 'google' in the subdomain but domain is secure-login.com). It flags abnormal constructs before parsing contents."
    },
    {
      title: "HTML DOM Structure Similarity",
      icon: FileCode,
      desc: "BeautifulSoup extracts the exact ordering sequence of HTML elements. We convert these tag arrays into text strings and run a TF-IDF vectoriser with bigram/trigram bounds. Cosine similarity determines if the document skeleton matches a trusted brand gateway."
    },
    {
      title: "Visual Layout Comparison",
      icon: Eye,
      desc: "Resizes screenshot canvases to standard dimensions (256x256) and converts pixels to RGB arrays. Root Mean Squared Error (RMSE) measures visual structure differences. This is robust to visual brand duplication, and can be extended to CNN Siamese feature models."
    },
    {
      title: "Configurable Risk Engine",
      icon: CheckCircle,
      desc: "Aggregates the individual scores through a transparent, weighted formula. By default: 45% HTML structure, 40% Visual layout, 15% URL reputation risk. Scores map directly to LOW, MEDIUM, HIGH, and CRITICAL classifications."
    }
  ];

  return (
    <div className="space-y-8 max-w-5xl mx-auto">
      {/* Title */}
      <div>
        <h1 className="text-xl font-bold uppercase tracking-widest text-zinc-300">
          Learn About AI Phishing Detection
        </h1>
        <p className="text-xs text-zinc-500">
          Educational resources explaining threats and the detection logic of the PhishGuard engine.
        </p>
      </div>

      {/* Cyber Security Knowledge Cards */}
      <div className="grid md:grid-cols-3 gap-5">
        {topics.map((t, idx) => (
          <div key={idx} className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-2">
            <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider">{t.title}</h3>
            <p className="text-xs text-zinc-400 leading-relaxed">{t.desc}</p>
          </div>
        ))}
      </div>

      {/* Pipeline Technical Breakdown */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          PhishGuard AI Core Pipeline Breakdown
        </h2>
        
        <div className="grid md:grid-cols-2 gap-4">
          {modules.map((m, idx) => {
            const Icon = m.icon;
            return (
              <div key={idx} className="p-5 rounded-xl glass-card border border-zinc-850 bg-zinc-950/20 flex gap-4 hover:border-cyan-500/10 transition">
                <div className="w-10 h-10 rounded-lg bg-zinc-900 border border-zinc-850 flex items-center justify-center flex-shrink-0 text-cyan-400">
                  <Icon className="w-5 h-5" />
                </div>
                <div className="space-y-1">
                  <h3 className="text-xs font-bold text-zinc-200 uppercase tracking-wider">{m.title}</h3>
                  <p className="text-xs text-zinc-400 leading-relaxed">{m.desc}</p>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
