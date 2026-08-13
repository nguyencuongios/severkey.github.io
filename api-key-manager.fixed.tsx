import React, { useEffect, useMemo, useState } from "react";
import {
  LayoutDashboard, Package as PackageIcon, KeyRound, Info, FileText,
  Plus, Trash2, RotateCcw, Search, Copy, Check, X, Ban, Smartphone,
  ChevronDown, ChevronUp, LogOut, Download, Book, ShieldAlert, Eye, EyeOff,
  Settings2, RefreshCw
} from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";

/*
  Secure dashboard version:
  - No window.storage for authoritative data.
  - All package/key state comes from the API.
  - Admin credentials are never hard-coded.
  - The API URL is configurable through VITE_API_URL.
  - The dashboard never receives the server HMAC secret or database credentials.

  Expected backend:
    POST /v1/admin/login
    GET  /v1/admin/packages
    POST /v1/admin/packages
    PATCH /v1/admin/packages/:id
    DELETE /v1/admin/packages/:id
    GET  /v1/admin/keys?package_id=...
    POST /v1/admin/key/create
    POST /v1/admin/key/revoke
    POST /v1/admin/key/reset
    DELETE /v1/admin/key/:id
    POST /v1/admin/device/ban
    POST /v1/admin/device/unban
    GET  /v1/admin/stats
*/

const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");

const DURATIONS = [
  { key: "1d", label: "1 ngày", ms: 86400000 },
  { key: "3d", label: "3 ngày", ms: 3 * 86400000 },
  { key: "7d", label: "7 ngày", ms: 7 * 86400000 },
  { key: "1th", label: "1 tháng", ms: 30 * 86400000 },
  { key: "3th", label: "3 tháng", ms: 90 * 86400000 },
  { key: "1nam", label: "1 năm", ms: 365 * 86400000 },
];

const fmtDate = (ts) => ts ? new Date(ts).toLocaleDateString("vi-VN", {
  day: "2-digit", month: "2-digit", year: "numeric"
}) : "—";

function timeLeft(expiresAt) {
  const diff = new Date(expiresAt).getTime() - Date.now();
  if (!expiresAt || diff <= 0) return { label: "Hết hạn", expired: true };
  const days = Math.floor(diff / 86400000);
  const hours = Math.floor((diff % 86400000) / 3600000);
  return { label: days > 0 ? `còn ${days} ngày` : `còn ${Math.max(1, hours)} giờ`, expired: false };
}

async function api(path, options = {}) {
  const token = sessionStorage.getItem("keyapi_admin_token");
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  let body = null;
  try { body = await res.json(); } catch {}

  if (res.status === 401) {
    sessionStorage.removeItem("keyapi_admin_token");
    window.dispatchEvent(new Event("keyapi:logout"));
  }
  if (!res.ok || body?.ok === false) {
    throw new Error(body?.error || `HTTP ${res.status}`);
  }
  return body;
}

function Badge({ tone = "pink", children }) {
  const tones = {
    pink: "bg-pink-100 text-pink-700 border-pink-200",
    green: "bg-emerald-100 text-emerald-700 border-emerald-200",
    amber: "bg-amber-100 text-amber-700 border-amber-200",
    rose: "bg-rose-100 text-rose-700 border-rose-200",
    gray: "bg-gray-100 text-gray-600 border-gray-200",
  };
  return <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border ${tones[tone]}`}>{children}</span>;
}

function CopyField({ value, mono = true }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      onClick={async () => {
        try { await navigator.clipboard.writeText(String(value ?? "")); } catch {}
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
      }}
      className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-pink-50 hover:bg-pink-100 border border-pink-200 text-pink-700 text-xs transition ${mono ? "font-mono" : ""}`}
      title="Sao chép"
    >
      {value || "—"} {copied ? <Check size={12}/> : <Copy size={12}/>}
    </button>
  );
}

function Field({ label, children }) {
  return <div className="mb-3"><label className="block text-xs font-medium text-gray-500 mb-1">{label}</label>{children}</div>;
}

function Toast({ msg, onClose }) {
  useEffect(() => { const t = setTimeout(onClose, 2400); return () => clearTimeout(t); }, [msg]);
  return <div className="fixed bottom-5 right-5 z-[100] bg-gray-900 text-white text-sm px-4 py-2.5 rounded-lg shadow-lg">{msg}</div>;
}

function Confirm({ title, desc, onCancel, onConfirm }) {
  return (
    <div className="fixed inset-0 bg-black/30 z-[90] flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl p-5 w-full max-w-sm shadow-xl border border-pink-100">
        <div className="flex items-center gap-2 text-rose-600 mb-2"><ShieldAlert size={18}/><h3 className="font-semibold">{title}</h3></div>
        <p className="text-sm text-gray-500 mb-4">{desc}</p>
        <div className="flex justify-end gap-2">
          <button onClick={onCancel} className="px-3 py-1.5 rounded-lg text-sm border border-gray-200 hover:bg-gray-50">Huỷ</button>
          <button onClick={onConfirm} className="px-3 py-1.5 rounded-lg text-sm bg-rose-500 text-white hover:bg-rose-600">Xác nhận</button>
        </div>
      </div>
    </div>
  );
}

const inputCls = "w-full px-3 py-2 rounded-lg border border-pink-200 bg-white text-sm text-gray-800 focus:outline-none focus:ring-2 focus:ring-pink-400 focus:border-transparent placeholder:text-gray-400";

function Login({ onLogin }) {
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [show, setShow] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    if (!user.trim() || !pass) return setErr("Vui lòng nhập tài khoản và mật khẩu");
    setBusy(true); setErr("");
    try {
      const r = await api("/v1/admin/login", {
        method: "POST",
        body: JSON.stringify({ username: user.trim(), password: pass })
      });
      sessionStorage.setItem("keyapi_admin_token", r.token);
      onLogin(user.trim());
    } catch (e) {
      setErr(e.message === "admin_auth_invalid" ? "Sai tài khoản hoặc mật khẩu" : e.message);
    } finally { setBusy(false); }
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-pink-50 via-white to-rose-50 flex items-center justify-center p-4">
      <div className="w-full max-w-sm">
        <div className="text-center mb-6">
          <div className="w-14 h-14 rounded-2xl bg-pink-500 text-white flex items-center justify-center mx-auto mb-3 shadow-lg shadow-pink-200"><KeyRound size={26}/></div>
          <h1 className="text-xl font-bold text-gray-800">Key Server Console</h1>
          <p className="text-sm text-gray-400 mt-1">Quản lý package & key phát triển</p>
        </div>
        <form onSubmit={submit} className="bg-white border border-pink-100 rounded-2xl p-6 shadow-xl shadow-pink-100/50">
          <Field label="Tài khoản"><input autoComplete="username" className={inputCls} value={user} onChange={e=>setUser(e.target.value)} placeholder="admin"/></Field>
          <Field label="Mật khẩu">
            <div className="relative">
              <input autoComplete="current-password" type={show ? "text":"password"} className={inputCls+" pr-9"} value={pass} onChange={e=>setPass(e.target.value)} placeholder="••••••••"/>
              <button type="button" onClick={()=>setShow(s=>!s)} className="absolute right-2.5 top-2.5 text-gray-400">{show?<EyeOff size={16}/>:<Eye size={16}/>}</button>
            </div>
          </Field>
          {err && <p className="text-xs text-rose-500 mb-2">{err}</p>}
          <button disabled={busy} className="w-full bg-pink-500 hover:bg-pink-600 disabled:opacity-50 text-white font-medium py-2.5 rounded-lg transition">
            {busy ? "Đang xác thực..." : "Đăng nhập"}
          </button>
          <p className="text-center text-xs text-gray-400 mt-4">Xác thực qua API server</p>
        </form>
      </div>
    </div>
  );
}

export default function App() {
  const [loggedIn, setLoggedIn] = useState(!!sessionStorage.getItem("keyapi_admin_token"));
  const [userName, setUserName] = useState("");
  const [tab, setTab] = useState("dashboard");
  const [packages, setPackages] = useState([]);
  const [keys, setKeys] = useState([]);
  const [stats, setStats] = useState({ packages:0, keys:0, bannedKeys:0, bannedDevices:0 });
  const [toast, setToast] = useState("");
  const [confirmModal, setConfirmModal] = useState(null);
  const [loading, setLoading] = useState(false);

  const notify = setToast;

  async function reload() {
    if (!loggedIn) return;
    setLoading(true);
    try {
      const [p, k, s] = await Promise.all([
        api("/v1/admin/packages"),
        api("/v1/admin/keys"),
        api("/v1/admin/stats")
      ]);
      setPackages(p.packages || []);
      setKeys(k.keys || []);
      setStats(s.stats || {});
    } catch (e) {
      if (e.message !== "Failed to fetch") notify(`Lỗi API: ${e.message}`);
    } finally { setLoading(false); }
  }

  useEffect(() => {
    const logout = () => setLoggedIn(false);
    window.addEventListener("keyapi:logout", logout);
    if (loggedIn) reload();
    return () => window.removeEventListener("keyapi:logout", logout);
  }, [loggedIn]);

  if (!loggedIn) return <Login onLogin={(u)=>{setUserName(u);setLoggedIn(true)}}/>;

  const nav = [
    {id:"dashboard",label:"Trang chủ",icon:LayoutDashboard},
    {id:"packages",label:"Quản lý Package",icon:PackageIcon},
    {id:"keys",label:"Quản lý Key",icon:KeyRound},
    {id:"usage",label:"Gói đang sử dụng",icon:Info},
    {id:"docs",label:"Tài liệu & Tích hợp",icon:FileText},
  ];

  function logout() {
    sessionStorage.removeItem("keyapi_admin_token");
    setLoggedIn(false);
  }

  return (
    <div className="min-h-screen bg-pink-50/40 flex text-gray-800">
      <aside className="w-60 shrink-0 bg-white border-r border-pink-100 flex flex-col">
        <div className="flex items-center gap-2 px-5 py-5 border-b border-pink-100">
          <div className="w-8 h-8 rounded-lg bg-pink-500 text-white flex items-center justify-center"><KeyRound size={16}/></div>
          <div><span className="font-bold text-gray-800 text-sm block">Key Server</span><span className="text-[10px] text-gray-400">{userName || "Admin"}</span></div>
        </div>
        <nav className="flex-1 py-4 px-3 space-y-1">
          {nav.map(n=>{const Icon=n.icon; const active=tab===n.id; return <button key={n.id} onClick={()=>setTab(n.id)} className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-sm font-medium transition ${active?"bg-pink-500 text-white shadow-md shadow-pink-200":"text-gray-500 hover:bg-pink-50 hover:text-pink-600"}`}><Icon size={16}/>{n.label}</button>})}
        </nav>
        <div className="p-3 border-t border-pink-100">
          <button onClick={logout} className="w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-sm text-gray-400 hover:bg-gray-50 hover:text-gray-600"><LogOut size={16}/> Đăng xuất</button>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-6 md:p-8">
        <div className="flex justify-end mb-4">
          <button disabled={loading} onClick={reload} className="inline-flex items-center gap-1.5 text-xs text-gray-500 border border-pink-200 bg-white px-3 py-1.5 rounded-lg hover:bg-pink-50"><RefreshCw size={13} className={loading?"animate-spin":""}/> Làm mới</button>
        </div>
        {tab==="dashboard" && <Dashboard packages={packages} keys={keys} stats={stats} notify={notify}/>}
        {tab==="packages" && <Packages packages={packages} keys={keys} reload={reload} notify={notify} setConfirmModal={setConfirmModal}/>}
        {tab==="keys" && <Keys packages={packages} keys={keys} reload={reload} notify={notify} setConfirmModal={setConfirmModal}/>}
        {tab==="usage" && <UsageInfo activePackage={packages[0]||null} keys={keys}/>}
        {tab==="docs" && <Docs activePackage={packages[0]||null}/>}
      </main>

      {toast && <Toast msg={toast} onClose={()=>setToast("")}/>}
      {confirmModal && <Confirm title={confirmModal.title} desc={confirmModal.desc} onCancel={()=>setConfirmModal(null)} onConfirm={async()=>{try{await confirmModal.onConfirm();}catch(e){notify("Lỗi: "+e.message)}finally{setConfirmModal(null)}}}/>}
    </div>
  );
}

function Dashboard({packages,keys,stats}) {
  const chartData = packages.map(p=>({
    name:p.name.length>10?p.name.slice(0,10)+"…":p.name,
    "Đã sử dụng":keys.filter(k=>k.packageId===p.id).reduce((s,k)=>s+(k.usedCount||0),0),
    "Còn lại":keys.filter(k=>k.packageId===p.id).reduce((s,k)=>s+Math.max((k.maxUses||0)-(k.usedCount||0),0),0)
  }));
  return <div>
    <h1 className="text-2xl font-bold text-gray-800 mb-1">Trang chủ</h1>
    <p className="text-sm text-gray-400 mb-6">Dữ liệu lấy trực tiếp từ API server</p>
    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
      <StatCard label="Package" value={stats.packages ?? packages.length} icon={PackageIcon}/>
      <StatCard label="Tổng key" value={stats.keys ?? keys.length} icon={KeyRound}/>
      <StatCard label="Key bị ban" value={stats.bannedKeys ?? 0} icon={Ban} tone="rose"/>
      <StatCard label="Thiết bị bị ban" value={stats.bannedDevices ?? 0} icon={Smartphone} tone="rose"/>
    </div>
    <div className="bg-white border border-pink-100 rounded-2xl p-5 shadow-sm">
      <h3 className="font-semibold text-gray-700 mb-4 text-sm">Lượt sử dụng theo package</h3>
      {chartData.length===0?<p className="text-sm text-gray-400 py-8 text-center">Chưa có package.</p>:
      <div style={{width:"100%",height:260}}><ResponsiveContainer><BarChart data={chartData}><CartesianGrid strokeDasharray="3 3" stroke="#fce7f3"/><XAxis dataKey="name" tick={{fontSize:12}}/><YAxis tick={{fontSize:12}} allowDecimals={false}/><Tooltip/><Bar dataKey="Đã sử dụng" fill="#ec4899" radius={[6,6,0,0]}/><Bar dataKey="Còn lại" fill="#fbcfe8" radius={[6,6,0,0]}/></BarChart></ResponsiveContainer></div>}
    </div>
  </div>;
}

function StatCard({label,value,icon:Icon,tone="pink"}) {
  return <div className="bg-white border border-pink-100 rounded-2xl p-4 shadow-sm"><div className={`w-9 h-9 rounded-lg flex items-center justify-center mb-3 ${tone==="rose"?"text-rose-500 bg-rose-50":"text-pink-500 bg-pink-50"}`}><Icon size={17}/></div><p className="text-2xl font-bold text-gray-800">{value}</p><p className="text-xs text-gray-400">{label}</p></div>;
}

const emptyForm={name:"",description:"",version:"1.0.0",status:"active",contactLink:"",updateLink:"",notifyMessage:""};

function Packages({packages,keys,reload,notify,setConfirmModal}) {
  const [show,setShow]=useState(false); const [form,setForm]=useState(emptyForm); const [editing,setEditing]=useState(null); const [expanded,setExpanded]=useState(null);

  function startEdit(p){setEditing(p.id);setForm({name:p.name||"",description:p.description||"",version:p.version||"1.0.0",status:p.status||"active",contactLink:p.contactLink||"",updateLink:p.updateLink||"",notifyMessage:p.notifyMessage||""});setShow(true)}
  async function save(){
    if(!form.name.trim()) return notify("Vui lòng nhập tên package");
    try{
      if(editing) await api(`/v1/admin/packages/${editing}`,{method:"PATCH",body:JSON.stringify(form)});
      else await api("/v1/admin/packages",{method:"POST",body:JSON.stringify(form)});
      await reload(); setShow(false);setEditing(null);setForm(emptyForm);notify(editing?"Đã lưu package":"Đã tạo package");
    }catch(e){notify("Lỗi: "+e.message)}
  }
  return <div>
    <div className="flex items-center justify-between mb-6"><div><h1 className="text-2xl font-bold text-gray-800">Quản lý Package</h1><p className="text-sm text-gray-400">Package được lưu trên server, không còn phụ thuộc browser storage.</p></div><button onClick={()=>{setEditing(null);setForm(emptyForm);setShow(v=>!v)}} className="flex items-center gap-1.5 bg-pink-500 hover:bg-pink-600 text-white text-sm font-medium px-4 py-2.5 rounded-xl"><Plus size={16}/> Tạo package</button></div>
    {show&&<div className="bg-white border border-pink-100 rounded-2xl p-5 mb-6 shadow-sm"><div className="grid md:grid-cols-2 gap-x-6">
      <Field label="Tên package"><input className={inputCls} value={form.name} onChange={e=>setForm({...form,name:e.target.value})}/></Field>
      <Field label="Version"><input className={inputCls} value={form.version} onChange={e=>setForm({...form,version:e.target.value})}/></Field>
      <Field label="Mô tả"><input className={inputCls} value={form.description} onChange={e=>setForm({...form,description:e.target.value})}/></Field>
      <Field label="Trạng thái"><select className={inputCls} value={form.status} onChange={e=>setForm({...form,status:e.target.value})}><option value="active">Đang hoạt động</option><option value="maintenance">Bảo trì</option><option value="disabled">Tắt</option></select></Field>
      <Field label="Link liên hệ"><input className={inputCls} value={form.contactLink} onChange={e=>setForm({...form,contactLink:e.target.value})}/></Field>
      <Field label="Link cập nhật"><input className={inputCls} value={form.updateLink} onChange={e=>setForm({...form,updateLink:e.target.value})}/></Field>
      <Field label="Thông báo"><input className={inputCls} value={form.notifyMessage} onChange={e=>setForm({...form,notifyMessage:e.target.value})}/></Field>
    </div><div className="flex justify-end gap-2 mt-3"><button onClick={()=>setShow(false)} className="px-4 py-2 rounded-lg text-sm border">Huỷ</button><button onClick={save} className="px-4 py-2 rounded-lg text-sm bg-pink-500 text-white">{editing?"Lưu":"Tạo package"}</button></div></div>}
    {packages.length===0?<EmptyState text="Chưa có package."/>:<div className="grid md:grid-cols-2 gap-4">{packages.map(p=>{
      const pkgKeys=keys.filter(k=>k.packageId===p.id); const open=expanded===p.id;
      return <div key={p.id} className="bg-white border border-pink-100 rounded-2xl p-5 shadow-sm">
        <div className="flex items-start justify-between"><div><h3 className="font-semibold">{p.name}</h3><p className="text-xs text-gray-400">v{p.version} · {fmtDate(p.createdAt)}</p></div><Badge tone={p.status==="active"?"green":p.status==="maintenance"?"amber":"rose"}>{p.status}</Badge></div>
        {p.description&&<p className="text-sm text-gray-500 mt-2">{p.description}</p>}
        <div className="flex gap-2 mt-3"><Badge tone="pink">{pkgKeys.length} key</Badge><Badge tone="gray">API ID: {p.api_id||p.apiId||"—"}</Badge></div>
        <button onClick={()=>setExpanded(open?null:p.id)} className="text-xs text-pink-600 flex items-center gap-1 mt-3">Key thuộc package {open?<ChevronUp size={12}/>:<ChevronDown size={12}/>}</button>
        {open&&<div className="mt-2 max-h-28 overflow-auto space-y-1">{pkgKeys.length?pkgKeys.map(k=><div key={k.id} className="text-xs bg-pink-50 rounded px-2 py-1 flex justify-between"><span>{k.key_prefix||k.name}</span><span>{k.usedCount}/{k.maxUses}</span></div>):<span className="text-xs text-gray-400">Chưa có key.</span>}</div>}
        <div className="flex gap-2 mt-4 pt-3 border-t border-pink-50"><button onClick={()=>startEdit(p)} className="text-xs px-2.5 py-1.5 rounded-lg border border-pink-200 text-pink-600"><Settings2 size={12} className="inline mr-1"/>Tuỳ chỉnh</button><button onClick={()=>setConfirmModal({title:"Xoá package",desc:`Xoá "${p.name}" và key liên quan?`,onConfirm:async()=>{await api(`/v1/admin/packages/${p.id}`,{method:"DELETE"});await reload();notify("Đã xoá package")}})} className="ml-auto text-xs px-2.5 py-1.5 rounded-lg border border-rose-200 text-rose-600"><Trash2 size={12} className="inline mr-1"/>Xoá</button></div>
      </div>
    })}</div>}
  </div>;
}

function Keys({packages,keys,reload,notify,setConfirmModal}) {
  const [pkgId,setPkgId]=useState(""); const [duration,setDuration]=useState("7d"); const [uses,setUses]=useState(1); const [search,setSearch]=useState("");
  useEffect(()=>{if(!pkgId&&packages.length)setPkgId(packages[0].id)},[packages,pkgId]);
  async function createKey(){
    if(!pkgId)return notify("Vui lòng chọn package");
    const d=DURATIONS.find(x=>x.key===duration);
    try{
      const r=await api("/v1/admin/key/create",{method:"POST",body:JSON.stringify({package_id:pkgId,max_uses:Number(uses)||1,expires_at:new Date(Date.now()+d.ms).toISOString()})});
      await reload();
      // The plaintext key is returned only at creation time.
      window.prompt("Key mới — hãy lưu lại ngay:",r.key);
      notify("Đã tạo key");
    }catch(e){notify("Lỗi: "+e.message)}
  }
  const filtered=keys.filter(k=>(k.name||k.key_prefix||"").toLowerCase().includes(search.toLowerCase()));
  return <div>
    <div className="flex items-center justify-between mb-6"><div><h1 className="text-2xl font-bold text-gray-800">Quản lý Key</h1><p className="text-sm text-gray-400">Plaintext key chỉ xuất hiện một lần lúc tạo.</p></div><button onClick={()=>setConfirmModal({title:"Dọn key",desc:"Xoá/revoke toàn bộ key?",onConfirm:async()=>{await api("/v1/admin/keys/revoke-all",{method:"POST"});await reload();notify("Đã revoke key")}})} className="flex items-center gap-1.5 text-sm border border-rose-200 text-rose-600 px-4 py-2.5 rounded-xl"><Trash2 size={15}/> Revoke all</button></div>
    <div className="bg-white border border-pink-100 rounded-2xl p-5 mb-6 shadow-sm"><h3 className="font-semibold text-sm mb-4">Tạo key nhanh</h3><div className="grid md:grid-cols-3 gap-4">
      <Field label="Package"><select className={inputCls} value={pkgId} onChange={e=>setPkgId(e.target.value)}>{packages.length?packages.map(p=><option key={p.id} value={p.id}>{p.name}</option>):<option value="">— Chưa có package —</option>}</select></Field>
      <Field label="Lượt dùng"><input type="number" min="1" className={inputCls} value={uses} onChange={e=>setUses(e.target.value)}/></Field>
      <Field label="Tạo"><button onClick={createKey} className="w-full bg-pink-500 text-white py-2 rounded-lg"><Plus size={15} className="inline mr-1"/>Tạo key</button></Field>
    </div><div className="flex flex-wrap gap-2">{DURATIONS.map(d=><button key={d.key} onClick={()=>setDuration(d.key)} className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${duration===d.key?"bg-pink-500 border-pink-500 text-white":"border-pink-200 text-pink-600"}`}>{d.label}</button>)}</div></div>
    <div className="bg-white border border-pink-100 rounded-2xl p-5 shadow-sm"><div className="flex items-center justify-between mb-4"><h3 className="font-semibold text-sm">Danh sách key ({filtered.length})</h3><div className="relative w-56"><Search size={14} className="absolute left-2.5 top-2.5 text-gray-400"/><input value={search} onChange={e=>setSearch(e.target.value)} placeholder="Tìm key..." className={inputCls+" pl-8"}/></div></div>
      {filtered.length===0?<EmptyState text="Không có key."/>:<div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-left text-xs text-gray-400 border-b"><th className="py-2">Key</th><th>Package</th><th>Lượt</th><th>Hạn</th><th>Trạng thái</th><th/></tr></thead><tbody>{filtered.map(k=>{const p=packages.find(x=>x.id===k.packageId);const tl=timeLeft(k.expiresAt);return <tr key={k.id} className="border-b border-pink-50"><td className="py-2.5"><span className="font-mono text-xs">{k.key_prefix||"••••••••"}</span></td><td className="text-gray-500">{p?.name||"—"}</td><td>{k.usedCount||0}/{k.maxUses}</td><td><Badge tone={tl.expired?"rose":"gray"}>{tl.label}</Badge></td><td><Badge tone={k.status==="revoked"?"rose":"green"}>{k.status==="revoked"?"Đã revoke":"Hoạt động"}</Badge></td><td><button onClick={()=>setConfirmModal({title:"Revoke key",desc:"Key sẽ không thể xác thực nữa.",onConfirm:async()=>{await api("/v1/admin/key/revoke",{method:"POST",body:JSON.stringify({id:k.id})});await reload();notify("Đã revoke key")}})} className="text-xs px-2 py-1 border border-rose-200 text-rose-600 rounded"><Ban size={11} className="inline mr-1"/>Revoke</button></td></tr>})}</tbody></table></div>}
    </div>
  </div>;
}

function UsageInfo({activePackage,keys}) {
  if(!activePackage)return <><h1 className="text-2xl font-bold mb-4">Thông tin gói đang sử dụng</h1><EmptyState text="Chưa có package."/></>;
  const pkgKeys=keys.filter(k=>k.packageId===activePackage.id);
  return <div><h1 className="text-2xl font-bold mb-1">Thông tin gói đang sử dụng</h1><p className="text-sm text-gray-400 mb-6">Thông tin đọc từ server</p><div className="bg-white border border-pink-100 rounded-2xl p-6 shadow-sm max-w-2xl"><div className="flex justify-between mb-4"><h2 className="text-lg font-bold">{activePackage.name}</h2><Badge tone={activePackage.status==="active"?"green":"amber"}>{activePackage.status}</Badge></div><p className="text-sm text-gray-500 mb-5">{activePackage.description||"Không có mô tả."}</p><div className="grid grid-cols-2 gap-4 text-sm"><InfoRow label="Version" value={`v${activePackage.version}`}/><InfoRow label="Ngày tạo" value={fmtDate(activePackage.createdAt)}/><InfoRow label="Tổng key" value={pkgKeys.length}/><InfoRow label="API ID" value={activePackage.api_id||activePackage.apiId||"—"}/></div></div></div>;
}

function Docs({activePackage}) {
  const apiId=activePackage?.api_id||activePackage?.apiId||"<PUBLIC_API_ID>";
  const snippet=`POST ${API_BASE||"https://api.example.com"}/v1/verify
Content-Type: application/json

{
  "api_id": "${apiId}",
  "key": "<USER_KEY>",
  "device_id": "<DEVICE_ID>",
  "nonce": "<RANDOM_NONCE>"
}

200 -> ok=true
403 -> invalid/revoked/expired/device mismatch
423 -> package unavailable`;
  return <div><h1 className="text-2xl font-bold mb-1">Tài liệu & Tích hợp API</h1><p className="text-sm text-gray-400 mb-6">Client chỉ cần public API ID; secret nằm trên server.</p><div className="space-y-5 max-w-3xl"><div className="bg-white border border-pink-100 rounded-2xl p-5 shadow-sm"><h3 className="font-semibold text-sm mb-3">Source API</h3><p className="text-sm text-gray-500">Backend source được quản lý riêng; không nhúng database credential hoặc HMAC secret vào tweak.</p><a href="/key-api-secure-source.zip" download className="inline-flex items-center gap-2 mt-3 bg-pink-500 text-white text-sm font-medium px-4 py-2.5 rounded-xl"><Download size={15}/> Download Source API</a></div><div className="bg-white border border-pink-100 rounded-2xl p-5 shadow-sm"><h3 className="font-semibold text-sm mb-3">Request verify</h3><pre className="bg-gray-900 text-pink-100 text-xs rounded-xl p-4 overflow-x-auto font-mono leading-relaxed">{snippet}</pre><div className="flex items-center gap-2 mt-3 text-xs text-gray-400"><Book size={13}/> Dùng HTTPS. Không đưa admin credential/server secret vào tweak.</div></div></div></div>;
}

function InfoRow({label,value}){return <div><p className="text-xs text-gray-400">{label}</p><p className="font-medium text-gray-700 break-all">{value}</p></div>}
function EmptyState({text}){return <div className="text-center py-14 border-2 border-dashed border-pink-100 rounded-2xl"><KeyRound size={28} className="mx-auto text-pink-200 mb-3"/><p className="text-sm text-gray-400">{text}</p></div>}
