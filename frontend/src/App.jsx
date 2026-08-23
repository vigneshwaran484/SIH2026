import { useState, useRef } from 'react';
import axios from 'axios';
import { UploadCloud, CheckCircle, XCircle, AlertTriangle, Info, MapPin, Hash, ShieldAlert } from 'lucide-react';

export default function App() {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  
  const fileInputRef = useRef(null);

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
      setResult(null);
      setError('');
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
      setResult(null);
      setError('');
    }
  };

  const analyzeEmail = async () => {
    if (!file) return;
    
    setLoading(true);
    setError('');
    const formData = new FormData();
    formData.append('file', file);
    
    try {
      const res = await axios.post('http://localhost:8080/analyze', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      setResult(res.data);
    } catch (err) {
      console.error(err);
      setError('Analysis failed. Make sure the backend is running.');
    } finally {
      setLoading(false);
    }
  };

  const getBadgeColor = (classification) => {
    switch(classification) {
      case 'Legitimate': return 'bg-green-100 text-green-800 border-green-200';
      case 'Suspicious': return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'Impersonated': return 'bg-orange-100 text-orange-800 border-orange-200';
      case 'Phishing': return 'bg-red-100 text-red-800 border-red-200';
      case 'Fraud/BEC': return 'bg-red-900 text-red-100 border-red-800';
      default: return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  const getProgressColor = (score) => {
    if (score <= 20) return 'bg-green-500';
    if (score <= 40) return 'bg-yellow-400';
    if (score <= 60) return 'bg-orange-500';
    if (score <= 80) return 'bg-red-500';
    return 'bg-red-800';
  };

  return (
    <div className="min-h-screen py-10 px-4 sm:px-6 lg:px-8 max-w-5xl mx-auto">
      <header className="mb-8 text-center">
        <h1 className="text-3xl font-extrabold text-gray-900 flex items-center justify-center gap-2">
          <ShieldAlert className="w-8 h-8 text-indigo-600" />
          AI Email Threat Detection
        </h1>
        <p className="mt-2 text-gray-600">Analyze .eml files for phishing, BEC, and impersonation attempts</p>
      </header>

      <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6 mb-8">
        <div 
          className="border-2 border-dashed border-gray-300 rounded-lg p-10 text-center hover:bg-gray-50 transition cursor-pointer"
          onClick={() => fileInputRef.current.click()}
          onDragOver={(e) => e.preventDefault()}
          onDrop={handleDrop}
        >
          <UploadCloud className="w-12 h-12 text-gray-400 mx-auto mb-4" />
          <p className="text-gray-700 font-medium">Drag & drop an .eml file here</p>
          <p className="text-gray-500 text-sm mt-1">or click to browse from your computer</p>
          <input 
            type="file" 
            accept=".eml" 
            className="hidden" 
            ref={fileInputRef} 
            onChange={handleFileChange}
          />
        </div>

        {file && (
          <div className="mt-4 flex items-center justify-between bg-gray-50 p-4 rounded-md border border-gray-200">
            <span className="text-sm text-gray-700 font-medium truncate">{file.name}</span>
            <button 
              onClick={analyzeEmail}
              disabled={loading}
              className="px-4 py-2 bg-indigo-600 text-white rounded-md text-sm font-medium hover:bg-indigo-700 disabled:opacity-50 transition"
            >
              {loading ? 'Analyzing...' : 'Analyze Email'}
            </button>
          </div>
        )}
        
        {error && <div className="mt-4 p-3 bg-red-50 text-red-700 rounded-md text-sm">{error}</div>}
      </div>

      {result && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {/* Main Score & Classification */}
          <div className="md:col-span-1 bg-white rounded-xl shadow-sm border border-gray-200 p-6 flex flex-col items-center justify-center text-center">
            <div className={`px-4 py-1 rounded-full border text-sm font-bold uppercase tracking-wider mb-6 ${getBadgeColor(result.classification)}`}>
              {result.classification}
            </div>
            
            <div className="relative w-32 h-32 flex items-center justify-center">
              <svg className="w-full h-full transform -rotate-90" viewBox="0 0 36 36">
                <path
                  className="text-gray-200"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="3"
                />
                <path
                  className={`${getProgressColor(result.score).replace('bg-', 'text-')}`}
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="3"
                  strokeDasharray={`${result.score}, 100`}
                />
              </svg>
              <div className="absolute text-4xl font-black text-gray-800">
                {result.score}
              </div>
            </div>
            <p className="text-gray-500 mt-4 text-sm font-medium">Risk Score (0-100)</p>
          </div>

          {/* Details */}
          <div className="md:col-span-2 flex flex-col gap-6">
            
            <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6">
              <h3 className="text-lg font-bold text-gray-800 border-b pb-2 mb-4">Sender Profile</h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
                <div>
                  <span className="text-gray-500 block text-xs uppercase tracking-wider font-semibold">From</span>
                  <span className="text-gray-900 break-all">{result.sender_info.from || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-gray-500 block text-xs uppercase tracking-wider font-semibold">Reply-To</span>
                  <span className="text-gray-900 break-all">{result.sender_info.reply_to || 'N/A'}</span>
                </div>
                <div className="sm:col-span-2 pt-2 flex items-start gap-2">
                  <MapPin className="w-5 h-5 text-indigo-500 shrink-0" />
                  <div>
                    <div className="text-gray-900 font-medium">
                      IP: {result.sender_info.ip}
                    </div>
                    <div className="text-gray-600">
                      {result.sender_info.city}, {result.sender_info.country}
                    </div>
                    {result.sender_info.demo_data && (
                      <span className="inline-block mt-1 px-2 py-0.5 bg-gray-100 text-gray-600 text-xs rounded border border-gray-300">
                        Demo Data Flag
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6">
              <h3 className="text-lg font-bold text-gray-800 border-b pb-2 mb-4">Threat Indicators</h3>
              {result.indicators.length === 0 ? (
                <div className="flex items-center text-green-600 gap-2">
                  <CheckCircle className="w-5 h-5" />
                  <span className="text-sm font-medium">No threats detected</span>
                </div>
              ) : (
                <ul className="space-y-3">
                  {result.indicators.map((ind, i) => (
                    <li key={i} className="flex items-start gap-3">
                      <XCircle className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
                      <span className="text-sm text-gray-800 font-medium">{ind.indicator}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            
            <div className="bg-gray-50 rounded-xl border border-gray-200 p-4">
              <div className="flex items-center gap-2 mb-2">
                <Hash className="w-4 h-4 text-gray-500" />
                <h4 className="text-sm font-bold text-gray-700">Evidence Hashing (Chain of Custody)</h4>
              </div>
              <div className="bg-gray-800 text-green-400 font-mono text-xs p-3 rounded overflow-x-auto break-all">
                SHA-256: {result.evidence_hash}
              </div>
              <p className="text-xs text-gray-500 mt-2 flex items-start gap-1">
                <Info className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                {result.evidence_note}
              </p>
            </div>

          </div>
        </div>
      )}
    </div>
  );
}
