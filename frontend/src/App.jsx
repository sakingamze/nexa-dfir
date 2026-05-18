import { useEffect, useMemo, useState } from "react";
import axios from "axios";
import "./App.css";

import {
  Chart as ChartJS,
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  BarElement,
} from "chart.js";

import { Pie, Bar } from "react-chartjs-2";

ChartJS.register(
  ArcElement,
  Tooltip,
  Legend,
  CategoryScale,
  LinearScale,
  BarElement
);

const API = "http://127.0.0.1:8000";

function App() {
  const [token, setToken] = useState(localStorage.getItem("token") || "");

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const [cases, setCases] = useState([]);
  const [caseId, setCaseId] = useState("");

  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");

  const [file, setFile] = useState(null);
  const [data, setData] = useState(null);

  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");

  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);

  const [sortConfig, setSortConfig] = useState({
    key: "final_risk_score",
    direction: "desc",
  });

  const authHeaders = {
    Authorization: `Bearer ${token}`,
  };

  const login = async () => {
    try {
      const res = await axios.post(
        `${API}/auth/login?username=${username}&password=${password}`
      );

      localStorage.setItem("token", res.data.access_token);
      setToken(res.data.access_token);
    } catch {
      alert("Login başarısız");
    }
  };

  const logout = () => {
    localStorage.clear();
    setToken("");
    setCases([]);
    setCaseId("");
    setData(null);
    setSelectedFile(null);
  };

  const loadCases = async () => {
    try {
      const res = await axios.get(`${API}/cases`, {
        headers: authHeaders,
      });

      setCases(res.data);

      if (res.data.length > 0 && !caseId) {
        setCaseId(String(res.data[0].id));
      }
    } catch {
      alert("Case listesi alınamadı");
    }
  };

  const createCase = async () => {
    if (!name.trim()) {
      alert("Case adı gir");
      return;
    }

    try {
      await axios.post(
        `${API}/cases?name=${encodeURIComponent(
          name
        )}&description=${encodeURIComponent(desc)}`,
        {},
        { headers: authHeaders }
      );

      setName("");
      setDesc("");
      await loadCases();
    } catch {
      alert("Case oluşturulamadı");
    }
  };

  const loadDashboard = async () => {
    if (!caseId) return;

    try {
      const res = await axios.get(`${API}/cases/${caseId}/dashboard`, {
        headers: authHeaders,
      });

      setData(res.data);
      setLastUpdated(new Date().toLocaleTimeString());
    } catch {
      setData(null);
    }
  };

  const upload = async () => {
    if (!caseId) {
      alert("Önce case seç");
      return;
    }

    if (!file) {
      alert("Dosya seç");
      return;
    }

    const form = new FormData();
    form.append("file", file);

    try {
      setLoading(true);

      await axios.post(`${API}/cases/${caseId}/upload`, form, {
        headers: {
          ...authHeaders,
          "Content-Type": "multipart/form-data",
        },
      });

      await loadDashboard();
    } catch {
      alert("Upload başarısız");
    } finally {
      setLoading(false);
    }
  };

  const downloadReport = async () => {
    if (!caseId) return;

    const res = await axios.get(`${API}/cases/${caseId}/report`, {
      headers: authHeaders,
      responseType: "blob",
    });

    const url = URL.createObjectURL(new Blob([res.data]));
    const a = document.createElement("a");
    a.href = url;
    a.download = "nexa-report.pdf";
    a.click();
  };

  useEffect(() => {
    if (token) {
      loadCases();
    }
  }, [token]);

  useEffect(() => {
    if (caseId) {
      loadDashboard();
    }
  }, [caseId]);

  useEffect(() => {
    if (!autoRefresh || !caseId) return;

    const interval = setInterval(() => {
      loadDashboard();
    }, 10000);

    return () => clearInterval(interval);
  }, [autoRefresh, caseId]);

  const allFiles = useMemo(() => {
    const files = data?.all_files || data?.top_files || [];

    return files.map((f) => ({
      ...f,
      risk_level: String(f.risk_level || "low").toLowerCase(),
      final_risk_score: Number(f.final_risk_score || 0),
      anomaly_label: String(f.anomaly_label || "normal").toLowerCase(),
      ioc_flags: Array.isArray(f.ioc_flags) ? f.ioc_flags : [],
      mitre: Array.isArray(f.mitre) ? f.mitre : [],
      matched_rules: Array.isArray(f.matched_rules) ? f.matched_rules : [],
    }));
  }, [data]);

  const riskCounts = useMemo(() => {
    const counts = { high: 0, medium: 0, low: 0 };

    allFiles.forEach((f) => {
      if (counts[f.risk_level] !== undefined) {
        counts[f.risk_level] += 1;
      }
    });

    return counts;
  }, [allFiles]);

  const totalFiles = allFiles.length;

  const totalAnomalies = allFiles.filter(
    (f) => f.anomaly_label === "anomaly"
  ).length;

  const totalIocs = allFiles.reduce(
    (sum, f) => sum + (f.ioc_flags?.length || 0),
    0
  );

  const maxRisk = allFiles.length
    ? Math.max(...allFiles.map((f) => f.final_risk_score))
    : 0;

  const filteredFiles = useMemo(() => {
    if (!allFiles.length) return [];

    const filtered = allFiles.filter((f) => {
      const filename = String(f.filename || "").toLowerCase();
      const path = String(f.path || "").toLowerCase();
      const query = search.toLowerCase();
      const normalizedRisk = String(f.risk_level || "low").toLowerCase();

      const matchesSearch =
        filename.includes(query) || path.includes(query);

      const matchesRisk =
        riskFilter === "all" || normalizedRisk === riskFilter;

      return matchesSearch && matchesRisk;
    });

    return [...filtered].sort((a, b) => {
      const aValue = a[sortConfig.key];
      const bValue = b[sortConfig.key];

      if (typeof aValue === "number") {
        return sortConfig.direction === "asc"
          ? aValue - bValue
          : bValue - aValue;
      }

      return sortConfig.direction === "asc"
        ? String(aValue).localeCompare(String(bValue))
        : String(bValue).localeCompare(String(aValue));
    });
  }, [allFiles, search, riskFilter, sortConfig]);

  const mitreMatrix = useMemo(() => {
    if (!allFiles.length) return [];

    const counts = {};

    allFiles.forEach((file) => {
      file.mitre?.forEach((technique) => {
        counts[technique] = (counts[technique] || 0) + 1;
      });
    });

    return Object.entries(counts)
      .map(([technique, count]) => ({
        technique,
        count,
      }))
      .sort((a, b) => b.count - a.count);
  }, [allFiles]);

  const handleSort = (key) => {
    setSortConfig((prev) => ({
      key,
      direction:
        prev.key === key && prev.direction === "asc" ? "desc" : "asc",
    }));
  };

  if (!token) {
    return (
      <div className="login-page">
        <div className="login-box">
          <h1>NEXA DFIR</h1>

          <input
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />

          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />

          <button onClick={login}>Login</button>
        </div>
      </div>
    );
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <h2>NEXA</h2>
          <span>DFIR Platform</span>
        </div>

        <nav className="nav">
          <a className="active">Dashboard</a>
          <a>Cases</a>
          <a>Artifacts</a>
          <a>IOC Feed</a>
          <a>Reports</a>
        </nav>
      </aside>

      <main className="app">
        <div className="topbar">
          <div>
            <h1>NEXA DFIR Dashboard</h1>
            {lastUpdated && (
              <span className="last-updated">Last updated: {lastUpdated}</span>
            )}
          </div>

          <button className="danger-btn" onClick={logout}>
            Logout
          </button>
        </div>

        <div className="panel-grid">
          <div className="card">
            <h2>Case Management</h2>

            <select value={caseId} onChange={(e) => setCaseId(e.target.value)}>
              <option value="">Case seç</option>

              {cases.map((c) => (
                <option key={c.id} value={String(c.id)}>
                  {c.name}
                </option>
              ))}
            </select>

            <button onClick={loadCases}>Refresh Cases</button>

            <input
              placeholder="Case name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />

            <input
              placeholder="Description"
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
            />

            <button onClick={createCase}>Create Case</button>
          </div>

          <div className="card">
            <h2>Artifact Upload</h2>

            <input
              type="file"
              accept=".csv"
              onChange={(e) => setFile(e.target.files[0])}
            />

            <button onClick={upload}>Upload CSV</button>
            <button onClick={loadDashboard}>Refresh Dashboard</button>
            <button onClick={downloadReport}>Download PDF Report</button>

            <label className="auto-refresh">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Auto refresh every 10s
            </label>
          </div>
        </div>

        {loading && (
          <div className="loading-card">
            <div className="scanner-line"></div>
            <strong>Analyzing artifacts...</strong>
            <span>Risk scoring, IOC extraction and anomaly detection running.</span>
          </div>
        )}

        {!data ? (
          <div className="card">
            <p>Henüz analiz verisi yok.</p>
          </div>
        ) : (
          <>
            <div className="card summary-card">
              <h2>AI Summary</h2>
              <p>{data.summary}</p>
            </div>

            <div className="card">
              <h2>Search & Filters</h2>

              <div className="filter-grid">
                <input
                  placeholder="Search filename or path..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />

                <select
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                >
                  <option value="all">All Risks</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>

            <div className="metrics-grid">
              <div className="metric-card">
                <span>Total Files</span>
                <strong>{totalFiles}</strong>
              </div>

              <div className="metric-card">
                <span>Anomalies</span>
                <strong>{totalAnomalies}</strong>
              </div>

              <div className="metric-card">
                <span>IOC Flags</span>
                <strong>{totalIocs}</strong>
              </div>

              <div className="metric-card">
                <span>Max Risk</span>
                <strong>{maxRisk}</strong>
              </div>
            </div>

            <div className="risk-grid">
              <div className="risk-card high">
                <h3>High Risk</h3>
                <p>{riskCounts.high}</p>
              </div>

              <div className="risk-card medium">
                <h3>Medium Risk</h3>
                <p>{riskCounts.medium}</p>
              </div>

              <div className="risk-card low">
                <h3>Low Risk</h3>
                <p>{riskCounts.low}</p>
              </div>
            </div>

            <div className="charts-grid">
              <div className="card">
                <h2>Risk Distribution</h2>

                <Pie
                  data={{
                    labels: ["High", "Medium", "Low"],
                    datasets: [
                      {
                        data: [
                          riskCounts.high,
                          riskCounts.medium,
                          riskCounts.low,
                        ],
                        backgroundColor: ["#ff5c7a", "#ffc857", "#3ee6b5"],
                        borderWidth: 0,
                      },
                    ],
                  }}
                />
              </div>

              <div className="card">
                <h2>Risk Score by Artifact</h2>

                <Bar
                  data={{
                    labels: filteredFiles.map((f) => f.filename),
                    datasets: [
                      {
                        label: "Final Risk Score",
                        data: filteredFiles.map((f) => f.final_risk_score),
                        backgroundColor: "#d88ab6",
                        borderRadius: 6,
                      },
                    ],
                  }}
                  options={{
                    responsive: true,
                    plugins: {
                      legend: {
                        display: false,
                      },
                    },
                    scales: {
                      x: {
                        ticks: {
                          color: "#a7aab5",
                        },
                      },
                      y: {
                        ticks: {
                          color: "#a7aab5",
                        },
                      },
                    },
                  }}
                />
              </div>
            </div>

            <div className="card">
              <h2>MITRE ATT&CK Matrix</h2>

              <div className="mitre-grid">
                {mitreMatrix.length > 0 ? (
                  mitreMatrix.map((item, index) => (
                    <div className="mitre-card" key={index}>
                      <strong>{item.technique}</strong>
                      <span>{item.count} detection</span>
                    </div>
                  ))
                ) : (
                  <p className="empty-text">No MITRE technique detected.</p>
                )}
              </div>
            </div>

            <div className="card">
              <h2>Top Suspicious Files</h2>

              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th onClick={() => handleSort("filename")}>File</th>
                      <th onClick={() => handleSort("final_risk_score")}>Risk</th>
                      <th onClick={() => handleSort("risk_level")}>Level</th>
                      <th onClick={() => handleSort("anomaly_label")}>Anomaly</th>
                      <th>MITRE</th>
                      <th>IOC</th>
                    </tr>
                  </thead>

                  <tbody>
                    {filteredFiles.map((f, index) => (
                      <tr
                        key={index}
                        onClick={() => setSelectedFile(f)}
                        className="clickable-row"
                      >
                        <td>
                          <strong>{f.filename}</strong>
                          <br />
                          <small>{f.path}</small>
                        </td>

                        <td>{f.final_risk_score}</td>

                        <td>
                          <span className={`badge ${f.risk_level}`}>
                            {f.risk_level}
                          </span>
                        </td>

                        <td>{f.anomaly_label}</td>

                        <td>
                          <div className="tags">
                            {f.mitre?.map((m, i) => (
                              <span className="tag mitre" key={i}>
                                {m}
                              </span>
                            ))}
                          </div>
                        </td>

                        <td>
                          <div className="tags">
                            {f.ioc_flags?.length > 0 ? (
                              f.ioc_flags.map((ioc, i) => (
                                <span className="tag ioc" key={i}>
                                  {ioc}
                                </span>
                              ))
                            ) : (
                              <span className="empty-text">No IOC</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <h2>IOC Intelligence</h2>

              <div className="ioc-grid">
                {filteredFiles
                  .filter((f) => f.ioc_flags?.length > 0)
                  .map((f, index) => (
                    <div className="ioc-card" key={index}>
                      <div className="ioc-top">
                        <strong>{f.filename}</strong>

                        <span className={`badge ${f.risk_level}`}>
                          {f.risk_level}
                        </span>
                      </div>

                      <div className="ioc-progress">
                        <div
                          className={`ioc-progress-fill ${f.risk_level}`}
                          style={{
                            width: `${Math.min(f.final_risk_score, 100)}%`,
                          }}
                        />
                      </div>

                      <div className="tags">
                        {f.ioc_flags.map((ioc, i) => (
                          <span className="tag ioc" key={i}>
                            {ioc}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
              </div>
            </div>

            <div className="card">
              <h2>Detection Rules Triggered</h2>

              <div className="rules-grid">
                {filteredFiles
                  .filter((f) => f.matched_rules && f.matched_rules.length > 0)
                  .map((f, index) => (
                    <div className="rule-card" key={index}>
                      <div className="rule-top">
                        <strong>{f.filename}</strong>
                        <span>+{f.rule_score || 0}</span>
                      </div>

                      <div className="tags">
                        {f.matched_rules.map((rule, i) => (
                          <span className="tag rule" key={i}>
                            {rule}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
              </div>
            </div>

            <div className="card">
              <h2>Threat Activity Feed</h2>

              <div className="feed-list">
                {filteredFiles.map((f, index) => (
                  <div className="feed-item" key={index}>
                    <div className={`feed-dot ${f.risk_level}`} />

                    <div className="feed-content">
                      <strong>{f.filename}</strong>

                      <p>
                        {f.risk_level?.toUpperCase()} risk activity detected in{" "}
                        {f.path}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <h2>Risk Insights</h2>

              <div className="insight-list">
                <div className="insight-item">
                  <strong>Critical Pattern</strong>
                  <p>
                    {riskCounts.high > 0
                      ? "High risk artifacts detected. Immediate review recommended."
                      : "No high risk artifact detected."}
                  </p>
                </div>

                <div className="insight-item">
                  <strong>Anomaly Status</strong>
                  <p>
                    {totalAnomalies > 0
                      ? `${totalAnomalies} anomalous artifact found by behavior analysis.`
                      : "No anomalous artifact detected."}
                  </p>
                </div>

                <div className="insight-item">
                  <strong>IOC Signal</strong>
                  <p>
                    {totalIocs > 0
                      ? `${totalIocs} IOC indicators were detected across uploaded artifacts.`
                      : "No IOC indicator detected."}
                  </p>
                </div>
              </div>
            </div>

            <div className="card">
              <h2>Incident Timeline</h2>

              {(data.timeline || []).map((t, index) => (
                <div className="timeline-item" key={index}>
                  <strong>{t.time}</strong>
                  <span className="timeline-event">{t.event}</span>
                  <p>
                    {t.process} → {t.target}
                  </p>
                </div>
              ))}
            </div>

            {selectedFile && (
              <div className="modal-overlay" onClick={() => setSelectedFile(null)}>
                <div className="file-modal" onClick={(e) => e.stopPropagation()}>
                  <div className="modal-top">
                    <h2>{selectedFile.filename}</h2>

                    <button onClick={() => setSelectedFile(null)}>✕</button>
                  </div>

                  <div className="modal-grid">
                    <div className="modal-card">
                      <span>Final Risk</span>
                      <strong>{selectedFile.final_risk_score}</strong>
                    </div>

                    <div className="modal-card">
                      <span>Rule Score</span>
                      <strong>{selectedFile.rule_score || 0}</strong>
                    </div>

                    <div className="modal-card">
                      <span>Anomaly</span>
                      <strong>{selectedFile.anomaly_label}</strong>
                    </div>

                    <div className="modal-card">
                      <span>Risk Level</span>
                      <strong>{selectedFile.risk_level}</strong>
                    </div>
                  </div>

                  <div className="detail-section">
                    <h3>Path</h3>
                    <p>{selectedFile.path}</p>
                  </div>

                  <div className="detail-section">
                    <h3>MITRE ATT&CK</h3>

                    <div className="tags">
                      {selectedFile.mitre?.map((m, i) => (
                        <span className="tag mitre" key={i}>
                          {m}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="detail-section">
                    <h3>IOC Indicators</h3>

                    <div className="tags">
                      {selectedFile.ioc_flags?.length > 0 ? (
                        selectedFile.ioc_flags.map((ioc, i) => (
                          <span className="tag ioc" key={i}>
                            {ioc}
                          </span>
                        ))
                      ) : (
                        <span className="empty-text">No IOC</span>
                      )}
                    </div>
                  </div>

                  <div className="detail-section">
                    <h3>Triggered Rules</h3>

                    <div className="tags">
                      {selectedFile.matched_rules?.length > 0 ? (
                        selectedFile.matched_rules.map((rule, i) => (
                          <span className="tag rule" key={i}>
                            {rule}
                          </span>
                        ))
                      ) : (
                        <span className="empty-text">No Rules</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </main>
    </div>
  );
}

export default App;