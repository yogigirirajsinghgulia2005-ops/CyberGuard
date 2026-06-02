export default function ModeSelector({ protectionMode, onModeChange }) {
  return (
    <div className="bg-gray-800 rounded-lg p-1 border border-gray-700 flex text-sm">
      <button 
        onClick={() => onModeChange('manual')}
        className={`px-4 py-2 rounded-md font-medium transition-all duration-200 ${protectionMode === 'manual' ? 'bg-blue-500/20 text-blue-400 border border-blue-500/50' : 'text-gray-400 hover:text-white border border-transparent'}`}
      >
        Manual
      </button>
      <button 
        onClick={() => onModeChange('smart')}
        className={`px-4 py-2 rounded-md font-medium transition-all duration-200 ${protectionMode === 'smart' ? 'bg-purple-500/20 text-purple-400 border border-purple-500/50 shadow-[0_0_8px_rgba(168,85,247,0.5)]' : 'text-gray-400 hover:text-white border border-transparent'}`}
      >
        Smart
      </button>
      <button 
        onClick={() => onModeChange('auto')}
        className={`px-4 py-2 rounded-md font-medium transition-all duration-200 ${protectionMode === 'auto' ? 'bg-red-500/20 text-red-400 border border-red-500/50 shadow-[0_0_8px_rgba(239,68,68,0.5)]' : 'text-gray-400 hover:text-white border border-transparent'}`}
      >
        Auto
      </button>
    </div>
  );
}
