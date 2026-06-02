import { useState, useEffect, useCallback } from 'react';
import axios from 'axios';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import SystemCards from '../components/SystemCards';
import ThreatPanels from '../components/ThreatPanels';
import HistoryTab from '../components/HistoryTab';
import ModeSelector from '../components/ModeSelector';

const API = 'http://localhost:8000';

export default function Dashboard() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [cpuHistory, setCpuHistory] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [netStats, setNetStats] = useState(null);
  const [netAlerts, setNetAlerts] = useState([]);
  const [threatAlerts, setThreatAlerts] = useState([]);
  const [aiStatus, setAiStatus] = useState({ trained: false, samples: 0 });
  const [aiAlerts, setAiAlerts] = useState([]);
  const [protectionMode, setProtectionMode] = useState('manual');
  const [historyLogs, setHistoryLogs] = useState([]);
  const [historyStats, setHistoryStats] = useState(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [toast, setToast] = useState('');

  const fetchStats = useCallback(async () => {
    try {
      const { data } = await axios.get(`${API}/api/system-stats`);
      setStats(data);
      setError(null);
      setCpuHistory(prev => {
        const next = [...prev, { time: new Date().toLocaleTimeString(), cpu: data.cpu_usage }];
        return next.length > 20 ? next.slice(-20) : next;
      });
      setLoading(false);
    } catch {
      setError('Monitoring Engine Offline');
      setLoading(false);
    }
  }, []);

  const fetchAlerts = useCallback(async () => {
    try { setAlerts((await axios.get(`${API}/api/file-alerts`)).data); } catch {}
  }, []);

  const fetchNetworkData = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        axios.get(`${API}/api/network-stats`),
        axios.get(`${API}/api/network-alerts`)
      ]);
      setNetStats(s.data);
      setNetAlerts(a.data);
    } catch {}
  }, []);

  const fetchThreatAlerts = useCallback(async () => {
    try { setThreatAlerts((await axios.get(`${API}/api/threat-alerts`)).data); } catch {}
  }, []);

  const fetchAiData = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        axios.get(`${API}/api/ai-status`),
        axios.get(`${API}/api/ai-alerts`)
      ]);
      setAiStatus(s.data);
      setAiAlerts(a.data);
    } catch {}
  }, []);

  const fetchSettings = useCallback(async () => {
    try { setProtectionMode((await axios.get(`${API}/api/settings`)).data.protection_mode || 'manual'); } catch {}
  }, []);

  const fetchHistory = useCallback(async () => {
    try {
      const [l, s] = await Promise.all([
        axios.get(`${API}/api/logs`),
        axios.get(`${API}/api/log-stats`)
      ]);
      setHistoryLogs(l.data);
      setHistoryStats(s.data);
    } catch {}
  }, []);

  const handleModeChange = useCallback(async (newMode) => {
    if (newMode === 'auto') {
      if (!window.confirm("⚠️ CyberGuard may automatically terminate threats. Continue?")) return;
    }
    try {
      await axios.post(`${API}/api/settings/mode`, { mode: newMode });
      setProtectionMode(newMode);
    } catch {
      alert('Failed to update protection mode');
    }
  }, []);

  const handleGenerateReport = useCallback(async () => {
    setIsGenerating(true);
    try {
      await axios.post(`${API}/api/generate-report`);
      setToast('Report Ready!');
      setTimeout(() => setToast(''), 3000);
      window.open(`${API}/api/download-report`, '_blank');
    } catch {
      alert('Failed to generate report');
    } finally {
      setIsGenerating(false);
    }
  }, []);

  useEffect(() => {
    fetchStats();
    fetchAlerts();
    fetchNetworkData();
    fetchThreatAlerts();
    fetchAiData();
    fetchSettings();
    fetchHistory();
    
    const intervals = [
      setInterval(fetchStats, 3000),
      setInterval(fetchAlerts, 4000),
      setInterval(fetchNetworkData, 5000),
      setInterval(fetchThreatAlerts, 5000),
      setInterval(fetchAiData, 5000),
      setInterval(fetchHistory, 6000),
    ];
    
    return () => intervals.forEach(clearInterval);
  }, [fetchStats, fetchAlerts, fetchNetworkData, fetchThreatAlerts, fetchAiData, fetchSettings, fetchHistory]);

  const getModeBadge = () => {
    const map = {
      manual: "bg-blue-500/20 text-blue-400 border border-blue-500/50 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider",
      auto: "bg-red-500/20 text-red-400 border border-red-500/50 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider shadow-[0_0_8px_rgba(239,68,68,0.5)] animate-pulse",
      smart: "bg-purple-500/20 text-purple-400 border border-purple-500/50 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider shadow-[0_0_8px_rgba(168,85,247,0.5)]"
    };
    const labels = { manual: 'Manual', auto: 'Auto', smart: 'Smart' };
    return <span className={map[protectionMode] || map.manual}>{labels[protectionMode] || 'Manual'}</span>;
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-gray-900 p-4 sm:p-8 text-white flex flex-col items-center justify-center">
        <div className="animate-pulse flex flex-col items-center w-full max-w-7xl">
          <div className="h-10 w-48 bg-gray-700 rounded mb-8 self-start"></div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 w-full">
            {[...Array(8)].map((_, i) => (
              <div key={i} className="bg-gray-800 p-6 rounded-xl border border-gray-700 h-28"></div>
            ))}
          </div>
          <div className="mt-8 bg-gray-800 p-6 rounded-xl border border-gray-700 h-64 w-full"></div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-900 p-4 sm:p-8 text-white relative">
      {/* Toast */}
      {toast && (
        <div className="fixed top-4 right-4 bg-green-500 text-white px-6 py-3 rounded-lg shadow-lg font-bold z-50 animate-bounce">
          ✓ {toast}
        </div>
      )}

      {/* Header */}
      <div className="flex flex-col lg:flex-row justify-between items-start lg:items-center mb-8 max-w-7xl mx-auto border-b border-gray-800 pb-4 gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-green-500 tracking-widest flex items-center gap-3">
            CYBERGUARD {getModeBadge()}
          </h1>
          <p className="text-gray-500 text-xs mt-1">
            {protectionMode === 'manual' && "User decides actions."}
            {protectionMode === 'auto' && "System responds automatically."}
            {protectionMode === 'smart' && "Hybrid protection."}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex gap-1 bg-gray-800 p-1 rounded-lg">
            <button onClick={() => setActiveTab('dashboard')}
              className={`px-3 py-1.5 rounded-md font-medium text-sm transition-colors ${activeTab === 'dashboard' ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-white'}`}>
              Dashboard
            </button>
            <button onClick={() => setActiveTab('history')}
              className={`px-3 py-1.5 rounded-md font-medium text-sm transition-colors ${activeTab === 'history' ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-white'}`}>
              History
            </button>
          </div>
          <ModeSelector protectionMode={protectionMode} onModeChange={handleModeChange} />
          {!error ? (
            <div className="flex items-center gap-2 bg-green-500/10 px-3 py-1.5 rounded-full border border-green-500/30 shadow-[0_0_10px_rgba(34,197,94,0.2)]">
              <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse"></div>
              <span className="text-green-500 font-semibold text-xs sm:text-sm">Secure</span>
            </div>
          ) : (
            <div className="flex items-center gap-2 bg-red-500/10 px-3 py-1.5 rounded-full border border-red-500/30">
              <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse"></div>
              <span className="text-red-500 font-semibold text-xs sm:text-sm">Offline</span>
            </div>
          )}
        </div>
      </div>

      {error ? (
        <div className="flex flex-col items-center justify-center h-64 border border-red-500/30 bg-gray-800/50 rounded-xl max-w-7xl mx-auto">
          <div className="text-6xl mb-4">⚠️</div>
          <h2 className="text-2xl font-bold text-red-500">{error}</h2>
          <p className="text-gray-400 mt-2">Retrying next cycle...</p>
        </div>
      ) : activeTab === 'dashboard' ? (
        <div className="max-w-7xl mx-auto">
          <SystemCards stats={stats} netStats={netStats} />

          <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 mb-6">
            <h3 className="text-gray-400 text-sm font-medium mb-6 uppercase tracking-wider">CPU History (Real-time)</h3>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={cpuHistory}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                  <XAxis dataKey="time" stroke="#9ca3af" tick={{ fill: '#9ca3af', fontSize: 12 }} tickMargin={10} />
                  <YAxis domain={[0, 100]} stroke="#9ca3af" tick={{ fill: '#9ca3af', fontSize: 12 }} tickMargin={10} />
                  <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '0.5rem' }} itemStyle={{ color: '#10b981' }} />
                  <Line type="monotone" dataKey="cpu" stroke="#10b981" strokeWidth={3}
                    dot={{ r: 4, fill: '#1f2937', stroke: '#10b981', strokeWidth: 2 }}
                    activeDot={{ r: 6, fill: '#10b981', stroke: '#fff', strokeWidth: 2 }}
                    isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          <ThreatPanels alerts={alerts} netAlerts={netAlerts} threatAlerts={threatAlerts} aiStatus={aiStatus} aiAlerts={aiAlerts} />
        </div>
      ) : (
        <HistoryTab historyLogs={historyLogs} historyStats={historyStats} isGenerating={isGenerating} onGenerateReport={handleGenerateReport} />
      )}
    </div>
  );
}
