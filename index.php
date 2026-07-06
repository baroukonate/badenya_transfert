<?php
declare(strict_types=1);
require_once __DIR__ . '/api/security.php';
require_once __DIR__ . '/api/db.php';
startAppSession();
$cspNonce = newCspNonce();
sendHtmlSecurityHeaders($cspNonce);
try {
    $pdo = db();
    // Garantit que les tables de sécurité existent avant toute vérification de session.
    ensureSecuritySchema($pdo);

    $userCount = (int)$pdo->query('SELECT COUNT(*) FROM app_users')->fetchColumn();
    if ($userCount === 0) {
        header('Location: setup_admin.php', true, 302);
        exit;
    }

    $currentUser = requireWebAuth($pdo);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('BadenyaTransfert bootstrap error: ' . $e->getMessage());
    exit('Connexion à la base de données impossible. Vérifiez config.php, démarrez MySQL et assurez-vous que la base badenya_transfert existe.');
}
$csrfToken = csrfToken();
?>
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BadenyaTransfert — Gestion des transferts MySQL</title>
<style nonce="<?= htmlspecialchars($cspNonce, ENT_QUOTES, 'UTF-8') ?>">

  :root{
    --bg:#F1EEE4;
    --surface:#FFFFFF;
    --surface-alt:#EAE4D3;
    --ink:#1B1B17;
    --ink-muted:#6F6957;
    --border:#DCD4BE;
    --navy:#15243F;
    --navy-light:#213658;
    --gold:#C08A2A;
    --gold-soft:#F1DFB2;
    --green:#1E7A5C;
    --green-soft:#DBEEE6;
    --red:#B23A3A;
    --red-soft:#F6DEDE;
    --amber:#B07722;
    --amber-soft:#F1E2C3;
    --radius-sm:6px;
    --radius-md:10px;
    --radius-lg:18px;
    --shadow:0 1px 2px rgba(20,18,10,.07), 0 10px 26px -14px rgba(20,18,10,.28);
    --font-display:system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif;
    --font-body:system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif;
    --font-mono:ui-monospace,'Cascadia Mono','Segoe UI Mono',Consolas,monospace;
    --sidebar-w:248px;
  }

  *,*::before,*::after{ box-sizing:border-box; }
  html,body{ margin:0; padding:0; }
  body{
    background:var(--bg);
    color:var(--ink);
    font-family:var(--font-body);
    font-size:15px;
    line-height:1.45;
    -webkit-font-smoothing:antialiased;
  }
  button, input{ font-family:inherit; font-size:inherit; color:inherit; }
  h1,h2,h3{ font-family:var(--font-display); margin:0; letter-spacing:-0.01em; }
  p{ margin:0; }
  ::selection{ background:var(--gold-soft); }

  *:focus-visible{ outline:2px solid var(--gold); outline-offset:2px; border-radius:4px; }

  @media (prefers-reduced-motion: reduce){
    *,*::before,*::after{
      animation-duration:.001ms !important;
      animation-iteration-count:1 !important;
      transition-duration:.001ms !important;
      scroll-behavior:auto !important;
    }
  }

  .app{ display:flex; min-height:100vh; align-items:stretch; }

  /* ---------- SIDEBAR ---------- */
  .sidebar{
    width:var(--sidebar-w);
    flex-shrink:0;
    background:var(--navy);
    color:#EDEAE0;
    display:flex;
    flex-direction:column;
    position:sticky;
    top:0;
    height:100vh;
  }
  .brand{
    display:flex; align-items:center; gap:12px;
    padding:26px 22px 20px;
    border-bottom:1px solid rgba(255,255,255,.08);
  }
  .brand-mark{
    width:38px; height:38px; border-radius:10px;
    background:var(--gold-soft);
    display:flex; align-items:center; justify-content:center;
    flex-shrink:0;
  }
  .brand-mark svg{ width:20px; height:20px; stroke:var(--navy); }
  .brand-text{ min-width:0; }
  .brand-name{ font-family:var(--font-display); font-weight:700; font-size:16.5px; line-height:1.2; color:#fff; }
  .brand-tag{ font-size:11.5px; color:#B9C0CE; margin-top:2px; }

  nav.tabs{ padding:16px 12px; display:flex; flex-direction:column; gap:2px; flex:1; overflow-y:auto; }
  .nav-item{
    display:flex; align-items:center; gap:11px;
    padding:10px 12px; border-radius:var(--radius-sm);
    background:transparent; border:none; cursor:pointer;
    color:#C9CEDA; text-align:left; width:100%;
    font-weight:500; font-size:14px;
    transition:background .15s ease, color .15s ease;
  }
  .nav-item svg{ width:18px; height:18px; stroke:currentColor; flex-shrink:0; }
  .nav-item:hover{ background:rgba(255,255,255,.06); color:#fff; }
  .nav-item.active{ background:var(--gold); color:var(--navy); font-weight:600; }
  .nav-item.active svg{ stroke:var(--navy); }
  .nav-badge{
    margin-left:auto; background:var(--red); color:#fff;
    font-size:11px; font-weight:700; padding:1px 7px; border-radius:999px;
    font-family:var(--font-mono);
  }
  .nav-item.active .nav-badge{ background:var(--navy); color:#fff; }

  .sidebar-foot{
    padding:16px 22px 20px; font-size:11.5px; color:#8891A3;
    border-top:1px solid rgba(255,255,255,.08);
  }

  /* ---------- MAIN ---------- */
  .content{ flex:1; min-width:0; padding:32px 40px 60px; max-width:1180px; }
  .topbar{ display:flex; align-items:baseline; justify-content:space-between; gap:16px; margin-bottom:26px; flex-wrap:wrap; }
  .topbar h1{ font-size:25px; }
  .topbar .sub{ color:var(--ink-muted); font-size:13.5px; margin-top:4px; }

  .view{ display:none; }
  .view.active{ display:block; animation:fadein .25s ease; }
  @keyframes fadein{ from{opacity:0; transform:translateY(4px);} to{opacity:1; transform:none;} }

  /* ---------- CARDS / STATS ---------- */
  .stat-grid{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:28px; }
  .stat-card{
    background:var(--surface); border:1px solid var(--border); border-radius:var(--radius-md);
    padding:18px 18px 16px; box-shadow:var(--shadow);
  }
  .stat-label{ font-size:12px; color:var(--ink-muted); font-weight:600; text-transform:uppercase; letter-spacing:.04em; }
  .stat-value{ font-family:var(--font-mono); font-size:22px; font-weight:600; margin-top:8px; letter-spacing:-0.01em; }
  .stat-value.gold{ color:var(--gold); }
  .stat-value.red{ color:var(--red); }
  .stat-value.green{ color:var(--green); }

  .panel{
    background:var(--surface); border:1px solid var(--border); border-radius:var(--radius-lg);
    box-shadow:var(--shadow); padding:24px;
  }
  .panel + .panel{ margin-top:20px; }
  .panel-head{ display:flex; align-items:center; justify-content:space-between; margin-bottom:16px; gap:12px; flex-wrap:wrap; }
  .panel-head h2{ font-size:16.5px; }

  /* ---------- FORM ---------- */
  .form-layout{ display:grid; grid-template-columns:1.15fr .85fr; gap:24px; align-items:start; }
  .field{ margin-bottom:16px; }
  .field label{ display:block; font-size:13px; font-weight:600; margin-bottom:6px; color:var(--ink); }
  .field .hint{ font-size:12px; color:var(--ink-muted); margin-top:5px; }
  .field .error{ font-size:12px; color:var(--red); margin-top:5px; display:none; font-weight:500; }
  .field.has-error .error{ display:block; }
  .field.has-error input{ border-color:var(--red); background:var(--red-soft); }
  .field input{
    width:100%; padding:10px 12px; border-radius:var(--radius-sm);
    border:1px solid var(--border); background:var(--bg);
    transition:border-color .15s ease, background .15s ease;
  }
  .field input:focus{ background:var(--surface); border-color:var(--gold); }
  .field input[readonly]{ background:var(--surface-alt); color:var(--ink-muted); cursor:not-allowed; }
  .row-2{ display:grid; grid-template-columns:1fr 1fr; gap:14px; }
  .optional-tag{ font-weight:400; color:var(--ink-muted); font-size:11.5px; }

  .btn{
    display:inline-flex; align-items:center; gap:8px; justify-content:center;
    padding:10px 18px; border-radius:var(--radius-sm); border:1px solid transparent;
    font-weight:600; font-size:13.5px; cursor:pointer; white-space:nowrap;
    transition:filter .15s ease, background .15s ease, border-color .15s ease;
  }
  .btn svg{ width:16px; height:16px; stroke:currentColor; }
  .btn-primary{ background:var(--navy); color:#fff; }
  .btn-primary:hover{ filter:brightness(1.15); }
  .btn-gold{ background:var(--gold); color:var(--navy); }
  .btn-gold:hover{ filter:brightness(1.06); }
  .btn-ghost{ background:transparent; color:var(--ink); border-color:var(--border); }
  .btn-ghost:hover{ background:var(--surface-alt); }
  .btn-danger{ background:transparent; color:var(--red); border-color:var(--red-soft); }
  .btn-danger:hover{ background:var(--red-soft); }
  .btn-sm{ padding:6px 11px; font-size:12.5px; border-radius:6px; }
  .btn:disabled{ opacity:.55; cursor:not-allowed; }
  .form-actions{ display:flex; gap:10px; margin-top:6px; }

  /* ---------- RECEIPT (signature element) ---------- */
  .receipt{
    background:var(--surface); border-radius:var(--radius-md); box-shadow:var(--shadow);
    padding:26px 26px 22px; position:relative; font-family:var(--font-mono);
    border:1px solid var(--border);
  }
  .receipt-eyebrow{ font-family:var(--font-body); font-size:11px; letter-spacing:.08em; text-transform:uppercase; color:var(--ink-muted); font-weight:600; }
  .receipt-brand{ font-family:var(--font-display); font-weight:700; font-size:17px; color:var(--navy); margin-top:4px; }
  .receipt-date{ font-size:12px; color:var(--ink-muted); margin-top:6px; }
  .receipt-perf{ position:relative; border-top:2px dashed var(--border); margin:18px -26px; height:0; }
  .receipt-perf::before, .receipt-perf::after{
    content:''; position:absolute; top:-11px; width:22px; height:22px; border-radius:50%; background:var(--bg);
  }
  .receipt-perf::before{ left:-11px; }
  .receipt-perf::after{ right:-11px; }
  .receipt-row{ display:flex; justify-content:space-between; align-items:baseline; font-size:13.5px; margin-bottom:8px; }
  .receipt-row .k{ font-family:var(--font-body); color:var(--ink-muted); }
  .receipt-row .v{ font-weight:600; }
  .receipt-hero{ text-align:center; margin:18px 0 6px; }
  .receipt-hero .k{ font-family:var(--font-body); font-size:11.5px; text-transform:uppercase; letter-spacing:.06em; color:var(--ink-muted); font-weight:600; }
  .receipt-hero .v{ font-size:30px; font-weight:700; color:var(--gold); margin-top:4px; letter-spacing:-0.01em; }
  .receipt-status{ text-align:center; margin-top:14px; }

  /* ---------- BADGES ---------- */
  .badge{ display:inline-flex; align-items:center; gap:6px; padding:4px 11px; border-radius:999px; font-weight:600; font-size:12px; font-family:var(--font-body); }
  .badge::before{ content:''; width:6px; height:6px; border-radius:50%; background:currentColor; }
  .badge-regle{ background:var(--green-soft); color:var(--green); }
  .badge-partiel{ background:var(--amber-soft); color:var(--amber); }
  .badge-non_regle{ background:var(--red-soft); color:var(--red); }

  /* ---------- TABLE ---------- */
  .table-scroll{ overflow-x:auto; }
  table{ width:100%; border-collapse:collapse; min-width:760px; }
  thead th{
    text-align:left; font-size:11.5px; text-transform:uppercase; letter-spacing:.04em;
    color:var(--ink-muted); font-weight:700; padding:0 12px 10px; border-bottom:1px solid var(--border);
    white-space:nowrap;
  }
  tbody td{ padding:13px 12px; border-bottom:1px solid var(--border); font-size:13.5px; vertical-align:middle; }
  tbody tr:last-child td{ border-bottom:none; }
  tbody tr:hover{ background:var(--bg); }
  .mono{ font-family:var(--font-mono); font-variant-numeric:tabular-nums; }
  .num{ text-align:right; }
  .client-cell{ font-weight:600; }
  .row-actions{ display:flex; gap:6px; justify-content:flex-end; flex-wrap:wrap; }
  .icon-btn{
    display:inline-flex; align-items:center; justify-content:center;
    width:30px; height:30px; border-radius:7px; border:1px solid var(--border);
    background:var(--surface); cursor:pointer; color:var(--ink-muted);
    transition:background .15s ease, color .15s ease, border-color .15s ease;
  }
  .icon-btn svg{ width:15px; height:15px; stroke:currentColor; }
  .icon-btn:hover{ background:var(--surface-alt); color:var(--ink); }
  .icon-btn.pay:hover{ color:var(--green); border-color:var(--green-soft); background:var(--green-soft); }
  .icon-btn.del:hover{ color:var(--red); border-color:var(--red-soft); background:var(--red-soft); }
  .transaction-cancelled{ background:var(--red-soft) !important; }
  .transaction-cancelled td{ color:var(--red) !important; text-decoration:line-through; text-decoration-thickness:1.5px; }
  .transaction-cancelled .row-actions, .transaction-cancelled .row-actions *{ text-decoration:none !important; }
  .transaction-cancelled .badge{ text-decoration:none !important; }
  .icon-btn.cancel-tx:hover{ color:var(--red); border-color:var(--red-soft); background:var(--red-soft); }
  .icon-btn.restore-tx{ color:var(--green); }
  .icon-btn.restore-tx:hover{ border-color:var(--green-soft); background:var(--green-soft); }
  .cancel-date{ font-size:12px; font-weight:600; color:var(--red); white-space:nowrap; }


  .filters{ display:flex; gap:10px; margin-bottom:16px; flex-wrap:wrap; }
  .filters input[type="text"], .filters input[type="date"], .filters select{
    padding:9px 12px; border-radius:var(--radius-sm); border:1px solid var(--border); background:var(--bg);
  }
  .filters input[type="text"]{ flex:1; min-width:200px; }

  .empty-state{ text-align:center; padding:50px 20px; color:var(--ink-muted); }
  .empty-state svg{ width:38px; height:38px; stroke:var(--border); margin-bottom:12px; }
  .empty-state .title{ font-family:var(--font-display); font-weight:600; color:var(--ink); font-size:15.5px; margin-bottom:6px; }

  .client-picker{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:20px; }
  .client-chip{
    padding:8px 14px; border-radius:999px; border:1px solid var(--border); background:var(--surface);
    cursor:pointer; font-size:13px; font-weight:500; display:flex; align-items:center; gap:8px;
  }
  .client-chip:hover{ border-color:var(--gold); }
  .client-chip.active{ background:var(--navy); color:#fff; border-color:var(--navy); }
  .client-chip .n{ font-family:var(--font-mono); font-size:11px; opacity:.75; }

  .summary-row{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:20px; }
  .summary-row .stat-card{ padding:14px 16px; }
  .summary-row .stat-value{ font-size:18px; }

  /* ---------- TOAST ---------- */
  #toastRoot{ position:fixed; bottom:22px; right:22px; display:flex; flex-direction:column; gap:10px; z-index:200; }
  .toast{
    background:var(--navy); color:#fff; padding:12px 18px; border-radius:var(--radius-sm);
    box-shadow:var(--shadow); font-size:13.5px; font-weight:500; max-width:320px;
    animation:toastin .2s ease; display:flex; align-items:center; gap:10px;
  }
  .toast.error{ background:var(--red); }
  @keyframes toastin{ from{ opacity:0; transform:translateY(8px);} to{opacity:1; transform:none;} }

  /* ---------- MODAL ---------- */
  #modalRoot:empty{ display:none; }
  .modal-backdrop{
    position:fixed; inset:0; background:rgba(15,15,10,.5); display:flex; align-items:center; justify-content:center;
    z-index:150; padding:20px;
  }
  .modal{
    background:var(--surface); border-radius:var(--radius-lg); box-shadow:var(--shadow);
    max-width:420px; width:100%; padding:24px; animation:modalin .18s ease;
  }
  @keyframes modalin{ from{opacity:0; transform:scale(.97);} to{opacity:1; transform:none;} }
  .modal h3{ font-size:17px; margin-bottom:8px; }
  .modal p.desc{ color:var(--ink-muted); font-size:13.5px; margin-bottom:16px; }
  .modal-actions{ display:flex; justify-content:flex-end; gap:10px; margin-top:18px; }

  .banner{
    display:flex; align-items:center; gap:10px; padding:11px 16px; border-radius:var(--radius-sm);
    background:var(--amber-soft); color:var(--amber); font-size:13px; font-weight:500; margin-bottom:20px;
  }
  .banner svg{ width:16px; height:16px; flex-shrink:0; }

  .loading-row{ padding:40px; text-align:center; color:var(--ink-muted); }

  .date-sort-head{display:inline-flex;align-items:center;gap:5px;white-space:nowrap;}
  .date-sort-controls{display:inline-flex;gap:2px;vertical-align:middle;}
  .date-sort-btn{
    width:22px;height:22px;padding:0;border:1px solid var(--border);border-radius:5px;
    background:var(--surface);color:var(--ink-muted);cursor:pointer;font-size:12px;line-height:1;
    display:inline-flex;align-items:center;justify-content:center;
  }
  .date-sort-btn:hover{background:var(--surface-alt);color:var(--ink);}
  .date-sort-btn.active{background:var(--navy);color:#fff;border-color:var(--navy);}

  .pagination{display:flex;align-items:center;justify-content:center;gap:6px;flex-wrap:wrap;margin-top:18px;}
  .pagination-info{font-size:12.5px;color:var(--ink-muted);margin-right:4px;}
  .page-btn{min-width:34px;height:34px;padding:0 9px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--ink);cursor:pointer;font-weight:600;font-size:12.5px;}
  .page-btn:hover:not(:disabled){background:var(--surface-alt);border-color:var(--gold);}
  .page-btn.active{background:var(--navy);color:#fff;border-color:var(--navy);}
  .page-btn:disabled{opacity:.45;cursor:not-allowed;}

  /* ---------- RESPONSIVE ---------- */
  @media (max-width: 980px){
    .stat-grid{ grid-template-columns:repeat(2,1fr); }
    .summary-row{ grid-template-columns:repeat(2,1fr); }
    .form-layout{ grid-template-columns:1fr; }
  }
  @media (max-width: 860px){
    .app{ flex-direction:column; }
    .sidebar{ width:100%; height:auto; position:relative; flex-direction:row; align-items:center; }
    .brand{ border-bottom:none; border-right:1px solid rgba(255,255,255,.08); padding:14px 16px; }
    nav.tabs{ flex-direction:row; padding:10px; overflow-x:auto; flex:1; }
    .nav-item{ width:auto; flex-shrink:0; }
    .sidebar-foot{ display:none; }
    .content{ padding:22px 16px 50px; }
  }
  @media (max-width: 560px){
    .stat-grid{ grid-template-columns:1fr 1fr; }
    .summary-row{ grid-template-columns:1fr 1fr; }
    .row-2{ grid-template-columns:1fr; }
    .topbar h1{ font-size:21px; }
  }


  /* ---------- CLIENTS / PAIEMENTS ---------- */
  .field select, .field textarea{
    width:100%; padding:10px 12px; border-radius:var(--radius-sm);
    border:1px solid var(--border); background:var(--bg);
    transition:border-color .15s ease, background .15s ease;
  }
  .field select:focus, .field textarea:focus{ background:var(--surface); border-color:var(--gold); }
  .filters select{ min-width:180px; }
  .modal-wide{ max-width:560px; }
  textarea{ resize:vertical; min-height:72px; }
  .row-actions .btn{ min-height:30px; }
  @media (max-width: 560px){
    .modal-wide{ max-width:100%; }
    .row-actions{ justify-content:flex-start; }
  }

  /* ---------- SWIFT IBRAHIM_DUBAI ---------- */
  .swift-formula{background:var(--surface-alt);border:1px solid var(--border);padding:12px 14px;border-radius:var(--radius-sm);font-family:var(--font-mono);font-size:12.5px;color:var(--navy);margin-bottom:16px;}
  .bulk-grid{display:grid;grid-template-columns:1fr 1.2fr 1fr 1fr auto;gap:10px;align-items:end;margin-bottom:10px;}
  .bulk-grid .field{margin-bottom:0;}
  .party-bulk-grid{display:grid;grid-template-columns:1.2fr 1fr 1.1fr 1.1fr auto;gap:10px;align-items:end;margin-bottom:10px;}
  .party-bulk-grid .field,.transaction-bulk-grid .field{margin-bottom:0;}
  .transaction-bulk-grid{display:grid;grid-template-columns:1fr 1.35fr .9fr .9fr .9fr auto;gap:10px;align-items:end;margin-bottom:10px;}
  .swift-actions{display:flex;gap:8px;flex-wrap:wrap;}
  #swiftNavItems,#bankNavItems,#ttNavItems{display:flex;flex-direction:column;gap:2px;}
  .nav-group{display:flex;flex-direction:column;gap:2px;}
  .nav-group-parent{font-family:var(--font-display);font-weight:700;color:#fff;border-top:1px solid rgba(255,255,255,.08);margin-top:7px;padding-top:12px;}
  .nav-group-parent .chev{margin-left:auto;font-size:12px;transition:transform .15s ease;}
  .nav-group.collapsed .nav-group-children{display:none!important;}
  .nav-subitem{padding-left:28px;font-size:13px;}
  .bank-done td{background:var(--green-soft)!important;color:var(--green);}
  .bank-cancelled td{color:var(--red)!important;text-decoration:line-through;}
  .bank-cancelled td:last-child{text-decoration:none;}
  @media(max-width:980px){.party-bulk-grid,.transaction-bulk-grid{grid-template-columns:1fr 1fr}.party-bulk-grid .bulk-remove,.transaction-bulk-grid .bulk-remove{align-self:end}}
  @media(max-width:760px){.bulk-grid{grid-template-columns:1fr 1fr}.bulk-grid .bulk-remove{align-self:end}}
  @media(max-width:520px){.bulk-grid,.party-bulk-grid,.transaction-bulk-grid{grid-template-columns:1fr}}


  /* ---------- PARAMÈTRES ---------- */
  .settings-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(260px,.7fr);gap:20px;align-items:start;}
  .settings-preview{padding:22px;border-radius:var(--radius-md);background:var(--navy);color:#fff;min-height:180px;display:flex;flex-direction:column;justify-content:center;gap:8px;}
  .settings-preview .preview-name{font-family:var(--font-display);font-size:24px;font-weight:700;overflow-wrap:anywhere;}
  .settings-preview .preview-currency{font-family:var(--font-mono);font-size:18px;color:var(--gold-soft);}

  /* ---------- RESPONSIVE RENFORCÉ ---------- */
  img,svg{max-width:100%;}
  .content,.panel,.form-layout>*,.settings-grid>*{min-width:0;}
  @media (max-width: 860px){
    .app{display:block;min-height:100vh;}
    .sidebar{width:100%;height:auto;position:relative;display:block;}
    .brand{padding:14px 16px;border-right:0;border-bottom:1px solid rgba(255,255,255,.08);}
    nav.tabs{display:flex;flex-direction:row;gap:6px;overflow-x:auto;overflow-y:hidden;padding:10px 12px;scrollbar-width:thin;-webkit-overflow-scrolling:touch;}
    nav.tabs>.nav-item{flex:0 0 auto;width:auto;}
    .nav-group{display:contents;}
    .nav-group-parent{display:none!important;}
    .nav-group-children{display:flex!important;flex:0 0 auto;gap:6px;}
    .nav-group-children .nav-item{flex:0 0 auto;width:auto;}
    .sidebar-foot{display:none;}
    .content{max-width:none;width:100%;padding:20px 14px 44px;}
    .settings-grid{grid-template-columns:1fr;}
  }
  @media (max-width: 700px){
    body{font-size:14px;}
    .content{padding:16px 10px 36px;}
    .topbar{margin-bottom:16px;align-items:flex-start;}
    .topbar h1{font-size:20px;overflow-wrap:anywhere;}
    .panel{padding:15px;border-radius:12px;}
    .panel-head{align-items:flex-start;}
    .panel-head,.panel-head .row-actions,.form-actions,.modal-actions{width:100%;}
    .panel-head .row-actions,.form-actions{display:flex;flex-wrap:wrap;}
    .panel-head .row-actions .btn,.form-actions .btn{flex:1 1 150px;}
    .stat-grid,.summary-row{grid-template-columns:1fr 1fr;gap:10px;}
    .stat-card{padding:14px;}
    .stat-value{font-size:18px;overflow-wrap:anywhere;}
    .row-2{grid-template-columns:1fr;gap:0;}
    .filters{display:grid;grid-template-columns:1fr;gap:8px;}
    .filters input[type="text"],.filters input[type="date"],.filters select,.filters .btn{width:100%;min-width:0;}
    .client-picker{flex-wrap:nowrap;overflow-x:auto;padding-bottom:6px;-webkit-overflow-scrolling:touch;}
    .client-chip{flex:0 0 auto;}
    .modal-backdrop{align-items:flex-end;padding:0;}
    .modal,.modal-wide{max-width:none;width:100%;max-height:92vh;overflow-y:auto;border-radius:18px 18px 0 0;padding:18px;}
    input,select,textarea,button{font-size:16px;}
    table{min-width:700px;}
    .table-scroll{margin-inline:-5px;padding-bottom:4px;-webkit-overflow-scrolling:touch;}
    .receipt{padding:18px;}
    .receipt-perf{margin-left:-18px;margin-right:-18px;}
    .receipt-hero .v{font-size:24px;}
  }
  @media (max-width: 460px){
    .stat-grid,.summary-row{grid-template-columns:1fr;}
    .brand-tag{display:none;}
    .brand{padding:11px 12px;}
    .brand-mark{width:34px;height:34px;}
    nav.tabs{padding:8px;}
    .nav-item{padding:9px 10px;font-size:13px;}
    .content{padding:12px 8px 30px;}
    .panel{padding:12px;}
    .btn{width:100%;}
    .row-actions .btn,.row-actions .icon-btn{width:auto;}
    #toastRoot{left:10px;right:10px;bottom:10px;}
    .toast{max-width:none;width:100%;}
  }


  .sidebar-foot{display:flex;flex-direction:column;gap:10px;}
  .logout-form{margin:0;}
  .logout-btn{width:100%;padding:7px 10px;border:1px solid rgba(255,255,255,.18);border-radius:6px;background:transparent;color:#C9CEDA;font-size:12px;cursor:pointer;text-align:center;}
  .logout-btn:hover{background:rgba(255,255,255,.08);color:#fff;}
  .session-user{color:#B9C0CE;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}


  .topbar-security{display:flex;align-items:center;gap:8px;flex-wrap:wrap;}
  .topbar-security form{margin:0;}
  .topbar-security .security-link,.topbar-security .security-submit{display:inline-flex;align-items:center;justify-content:center;padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--ink);font-size:12px;font-weight:600;text-decoration:none;cursor:pointer;}
  .topbar-security .security-link:hover,.topbar-security .security-submit:hover{background:var(--surface-alt);}
  @media (max-width:560px){.topbar-security{width:100%;}.topbar-security .security-link,.topbar-security .security-submit{width:auto;}}

</style>
</head>
<body>

<div class="app">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-mark">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8h13l-3-3"/><path d="M20 16H7l3 3"/></svg>
      </div>
      <div class="brand-text">
        <div class="brand-name">BadenyaTransfert</div>
        <div class="brand-tag">Gestion des transferts</div>
      </div>
    </div>
    <nav class="tabs" id="navTabs">
      <button class="nav-item" data-tab="dashboard">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
        Tableau de bord
      </button>
      <button class="nav-item" data-tab="new">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg>
        Nouvelle transaction
      </button>
      <div class="nav-group" id="clientsNavGroup">
        <button class="nav-item nav-group-parent" data-action="toggle-nav-group" data-group="clients">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/></svg>
          Clients <span class="chev">▾</span>
        </button>
        <div class="nav-group-children">
          <button class="nav-item nav-subitem" data-tab="clients">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg> Répertoire et comptes
          </button>
          <button class="nav-item nav-subitem" data-tab="unpaid">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 L22 20 L2 20 Z"/><line x1="12" y1="9" x2="12" y2="14"/></svg>
            <span>Clients non réglés</span><span class="nav-badge" id="unpaidBadge" style="display:none;">0</span>
          </button>
          <button class="nav-item nav-subitem" data-tab="client-cancelled">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 8l8 8"/><path d="M16 8l-8 8"/></svg>
            <span>Swifts annulés</span>
          </button>
        </div>
      </div>
      <div class="nav-group" id="suppliersNavGroup">
        <button class="nav-item nav-group-parent" data-action="toggle-nav-group" data-group="suppliers">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7h18"/><path d="M5 7V4h14v3"/><rect x="4" y="7" width="16" height="13" rx="2"/></svg>
          Fournisseurs <span class="chev">▾</span>
        </button>
        <div class="nav-group-children">
          <button class="nav-item nav-subitem" data-tab="suppliers">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="7" width="16" height="13" rx="2"/><path d="M8 11h8"/></svg> Répertoire et comptes
          </button>
          <button class="nav-item nav-subitem" data-tab="supplier-unpaid">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 L22 20 L2 20 Z"/><line x1="12" y1="9" x2="12" y2="14"/></svg>
            <span>Fournisseurs non réglés</span><span class="nav-badge" id="supplierUnpaidBadge" style="display:none;">0</span>
          </button>
          <button class="nav-item nav-subitem" data-tab="supplier-cancelled">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 8l8 8"/><path d="M16 8l-8 8"/></svg>
            <span>Swifts annulés</span>
          </button>
        </div>
      </div>
      <div class="nav-group" id="swiftNavGroup">
        <button class="nav-item nav-group-parent" data-action="toggle-nav-group" data-group="swift">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8h13l-3-3"/><path d="M20 16H7l3 3"/></svg>
          Swift <span class="chev">▾</span>
        </button>
        <div class="nav-group-children" id="swiftNavItems"></div>
        <div class="nav-group-children"><button class="nav-item nav-subitem" data-tab="swift-cancelled">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 8l8 8"/><path d="M16 8l-8 8"/></svg> Swifts annulés
        </button></div>
        <div class="nav-group-children"><button class="nav-item nav-subitem" data-action="new-swift-account">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg> Nouveau Swift
        </button></div>
      </div>
      <div class="nav-group" id="bankNavGroup">
        <button class="nav-item nav-group-parent" data-action="toggle-nav-group" data-group="bank">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="8" width="18" height="12" rx="2"/><path d="M6 8V5h12v3"/><path d="M7 12h10"/></svg>
          Banque <span class="chev">▾</span>
        </button>
        <div class="nav-group-children" id="bankNavItems"></div>
        <div class="nav-group-children"><button class="nav-item nav-subitem" data-action="new-bank-account">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg> Nouvelle banque
        </button></div>
      </div>
      <div class="nav-group" id="ttNavGroup">
        <button class="nav-item nav-group-parent" data-action="toggle-nav-group" data-group="tt">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 9h10"/><path d="M7 13h6"/></svg>
          Compte TT <span class="chev">▾</span>
        </button>
        <div class="nav-group-children" id="ttNavItems"></div>
        <div class="nav-group-children"><button class="nav-item nav-subitem" data-tab="tt-cancelled">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 8l8 8"/><path d="M16 8l-8 8"/></svg> TT annulées
        </button></div>
        <div class="nav-group-children"><button class="nav-item nav-subitem" data-action="new-tt-account">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg> Nouveau Compte TT
        </button></div>
      </div>

      <button class="nav-item" data-tab="settings">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.83 2.83-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 .6 1.7 1.7 0 0 0-.4 1.1V21h-4v-.09A1.7 1.7 0 0 0 8.6 19.4a1.7 1.7 0 0 0-1.88.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-.6-1 1.7 1.7 0 0 0-1.1-.4H3v-4h.09A1.7 1.7 0 0 0 4.6 8.6a1.7 1.7 0 0 0-.34-1.88l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-.6 1.7 1.7 0 0 0 .4-1.1V3h4v.09A1.7 1.7 0 0 0 15.4 4.6a1.7 1.7 0 0 0 1.88-.34l.06-.06 2.83 2.83-.06.06A1.7 1.7 0 0 0 19.4 9c.1.4.3.7.6 1 .3.2.7.4 1.1.4H21v4h-.09a1.7 1.7 0 0 0-1.51.6z"/></svg>
        Paramètres
      </button>
    </nav>
    <div class="sidebar-foot"><span class="sidebar-site-label">BadenyaTransfert · Outil interne de gestion</span><span class="session-user">Connecté : <?= htmlspecialchars((string)$currentUser['username'], ENT_QUOTES, 'UTF-8') ?></span><form class="logout-form" method="post" action="logout.php"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"><button class="logout-btn" type="submit">Déconnexion</button></form></div>
  </aside>

  <main class="content">
    <div class="topbar">
      <div>
        <h1 id="pageTitle">Tableau de bord</h1>
        <div class="sub" id="pageSub">Vue d'ensemble de vos transferts</div>
      </div>
      <div class="topbar-security">
        <a class="security-link" href="change_password.php">Mot de passe</a>
        <form method="post" action="logout.php"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>"><button class="security-submit" type="submit">Déconnexion</button></form>
      </div>
    </div>

    <section class="view" id="view-dashboard"></section>
    <section class="view" id="view-new"></section>
    <section class="view" id="view-list"></section>
    <section class="view" id="view-clients"></section>
    <section class="view" id="view-payments"></section>
    <section class="view" id="view-unpaid"></section>
    <section class="view" id="view-client-cancelled"></section>
    <section class="view" id="view-suppliers"></section>
    <section class="view" id="view-supplier-unpaid"></section>
    <section class="view" id="view-supplier-cancelled"></section>
    <section class="view" id="view-swift-ibrahim"></section>
    <section class="view" id="view-swift-cancelled"></section>
    <section class="view" id="view-bank"></section>
    <section class="view" id="view-tt"></section>
    <section class="view" id="view-tt-cancelled"></section>
    <section class="view" id="view-settings"></section>
  </main>
</div>

<div id="modalRoot"></div>
<div id="toastRoot"></div>

<script nonce="<?= htmlspecialchars($cspNonce, ENT_QUOTES, 'UTF-8') ?>">
(function(){
  "use strict";
  const CSRF_TOKEN = <?= json_encode($csrfToken, JSON_UNESCAPED_SLASHES) ?>;

  /* ============================================================
     1. OUTILS & CALCULS
     ============================================================ */
  function toNumber(v){
    if(typeof v === 'number') return Number.isFinite(v) ? v : 0;
    if(v === null || v === undefined || v === '') return 0;
    const n = parseFloat(String(v).replace(',', '.'));
    return Number.isFinite(n) ? n : 0;
  }
  function round2(v){ return Math.round(toNumber(v) * 100) / 100; }
  function computeFCFA(usd, taux){ return round2(toNumber(usd) * toNumber(taux)); }
  function computeRestant(fcfa, paye){ return round2(toNumber(fcfa) - toNumber(paye)); }
  function statusOf(fcfa, paye){
    const r = computeRestant(fcfa, paye);
    if(r <= 0.009) return 'regle';
    return toNumber(paye) > 0 ? 'partiel' : 'non_regle';
  }
  function formatUSD(n){
    return toNumber(n).toLocaleString('en-US', {minimumFractionDigits:2, maximumFractionDigits:2});
  }
  function formatTaux(n){
    return toNumber(n).toLocaleString('fr-FR', {minimumFractionDigits:2, maximumFractionDigits:4});
  }
  function formatFCFANumber(n){
    return Math.round(toNumber(n)).toLocaleString('fr-FR').replace(/\u202f/g,' ');
  }
  function appSiteName(){ return normalizeName(state?.appSettings?.siteName || 'BadenyaTransfert') || 'BadenyaTransfert'; }
  function appCurrency(){ return String(state?.appSettings?.currency || 'FCFA').trim().toUpperCase() || 'FCFA'; }
  function formatFCFA(n){
    return Math.round(toNumber(n)).toLocaleString('fr-FR').replace(/\u202f/g,' ') + ' ' + appCurrency();
  }
  function esc(s){
    return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
  }
  function makeId(prefix){ return prefix + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2,8); }
  function todayISO(){
    const d = new Date();
    const p = n => String(n).padStart(2,'0');
    return d.getFullYear() + '-' + p(d.getMonth()+1) + '-' + p(d.getDate());
  }
  function formatDateFR(iso){
    if(!iso || typeof iso !== 'string') return '—';
    const p = iso.split('-');
    return p.length === 3 ? p[2] + '/' + p[1] + '/' + p[0] : esc(iso);
  }
  function normalizeName(v){ return String(v || '').trim().replace(/\s+/g,' '); }
  function clientKey(v){ return normalizeName(v).toLowerCase(); }
  function normalizeNumericSearch(value){
    let s=String(value??'').trim().replace(/\s+/g,'');
    if(!s)return '';
    if(s.includes(',')&&s.includes('.')){
      s=s.replace(/,/g,'');
    }else if(s.includes(',')&&!s.includes('.')){
      const parts=s.split(',');
      if(parts.length===2&&parts[1].length<=2)s=parts[0]+'.'+parts[1];
      else s=parts.join('');
    }
    const n=Number(s);
    return Number.isFinite(n)?String(n):s.toLowerCase();
  }
  function cancelledSearchMatch(query,usd,accountName){
    const qText=String(query??'').trim().toLowerCase();
    if(!qText)return true;
    const qNum=normalizeNumericSearch(qText);
    const usdNum=normalizeNumericSearch(usd);
    const usdRaw=String(toNumber(usd));
    const usdUS=toNumber(usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2}).toLowerCase();
    const usdFR=toNumber(usd).toLocaleString('fr-FR',{minimumFractionDigits:2,maximumFractionDigits:2}).replace(/\u202f/g,' ').toLowerCase();
    const account=String(accountName||'').toLowerCase();
    return account.includes(qText)||usdRaw.includes(qText)||usdUS.includes(qText)||usdFR.includes(qText)||(qNum&&usdNum.includes(qNum));
  }
  function rerenderSearchKeepingFocus(renderFn,inputId,value,caret){
    renderFn();
    const input=document.getElementById(inputId);
    if(!input)return;
    input.focus();
    const pos=Math.min(Number.isInteger(caret)?caret:String(value).length,String(value).length);
    try{input.setSelectionRange(pos,pos);}catch(err){}
  }

  function applyAppSettingsToUI(){
    const name=appSiteName(), currency=appCurrency();
    document.querySelectorAll('.brand-name').forEach(el=>{el.textContent=name;});
    const foot=document.querySelector('.sidebar-site-label');if(foot)foot.textContent=name+' · Outil interne de gestion';
    const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
    const nodes=[];while(walker.nextNode())nodes.push(walker.currentNode);
    nodes.forEach(node=>{
      if(node.parentElement?.closest('script,style'))return;
      if(node.nodeValue && node.nodeValue.includes('FCFA')) node.nodeValue=node.nodeValue.replace(/FCFA/g,currency);
      if(node.nodeValue && node.nodeValue.includes('BadenyaTransfert')) node.nodeValue=node.nodeValue.replace(/BadenyaTransfert/g,name);
    });
    document.querySelectorAll('[placeholder]').forEach(el=>{
      if(el.placeholder.includes('FCFA'))el.placeholder=el.placeholder.replace(/FCFA/g,currency);
    });
  }

  /* ============================================================
     2. ÉTAT & PERSISTANCE
     ============================================================ */
  const state = {
    appSettings:{siteName:'BadenyaTransfert',currency:'FCFA'},
    serverRevision:1,
    clients: [],
    transactions: [],
    payments: [],
    suppliers: [],
    supplierTransactions: [],
    supplierPayments: [],
    swiftAccounts: [],
    selectedSwiftAccountId: '',
    swiftPageByAccount: {},
    swiftDateFromByAccount: {},
    swiftDateToByAccount: {},
    swiftSortOrderByAccount: {},
    swiftCancelledSearch: '',
    bankAccounts: [],
    selectedBankAccountId: '',
    bankPageByAccount: {},
    bankDateFromByAccount: {},
    bankDateToByAccount: {},
    bankSortOrderByAccount: {},
    bankDashboardDateByAccount: {},
    ttAccounts: [],
    selectedTTAccountId: '',
    ttPageByAccount: {},
    ttDateFromByAccount: {},
    ttDateToByAccount: {},
    ttSortOrderByAccount: {},
    ttDashboardDateByAccount: {},
    ttCancelledSearch: '',
    navGroupsOpen:{clients:true,suppliers:true,swift:true,bank:true,tt:true},
    loading: true,
    storageAvailable: true,
    activeTab: 'dashboard',
    editingId: null,
    formClientId: '',
    listSearch: '',
    listStatus: 'all',
    paymentSearch: '',
    unpaidSearch: '',
    clientCancelledSearch: '',
    selectedClient: null,
    byClientClientSearch: '',
    byClientDateFrom: '',
    byClientDateTo: '',
    byClientSortOrder: 'asc',
    clientFilter: '',
    clientDirectoryPage: 1,
    clientHistoryPage: 1,
    supplierFilter: '',
    supplierDirectoryPage: 1,
    supplierHistoryPage: 1,
    supplierUnpaidSearch: '',
    supplierCancelledSearch: '',
    selectedSupplier: null,
    bySupplierSearch: '',
    bySupplierDateFrom: '',
    bySupplierDateTo: '',
    bySupplierSortOrder: 'asc',
    modal: null
  };

  const STORAGE_KEY = 'badenya_transfer_app_v2';
  const LEGACY_KEY = 'transactions';
  const API_URL = 'api/data.php';

  async function apiRequest(method='GET', body=null){
    const options = {
      method,
      credentials:'same-origin',
      cache:'no-store',
      headers:{'Accept':'application/json','X-Requested-With':'XMLHttpRequest'}
    };
    if(body !== null){
      options.headers['Content-Type']='application/json';
      options.headers['X-CSRF-Token']=CSRF_TOKEN;
      options.body=JSON.stringify(body);
    }
    const response = await fetch(API_URL, options);
    let data=null;
    try{ data=await response.json(); }catch(err){
      if(response.status===401){window.location.assign('login.php');}
      throw new Error('Réponse invalide du serveur.');
    }
    if(response.status===401){
      window.location.assign('login.php');
      throw new Error('Session expirée.');
    }
    if(!response.ok || !data?.ok){
      const error=new Error(data?.message || `Erreur serveur (${response.status}).`);
      error.status=response.status;
      error.serverRevision=data?.revision;
      throw error;
    }
    return data;
  }

  function readLegacyBrowserData(){
    try{
      const current=localStorage.getItem(STORAGE_KEY);
      if(current) return JSON.parse(current);
      const legacy=localStorage.getItem(LEGACY_KEY);
      if(legacy) return JSON.parse(legacy);
    }catch(err){}
    return null;
  }

  function isDataSetEmpty(raw){
    return !raw || (
      (!Array.isArray(raw.clients) || raw.clients.length===0) &&
      (!Array.isArray(raw.transactions) || raw.transactions.length===0) &&
      (!Array.isArray(raw.payments) || raw.payments.length===0) &&
      (!Array.isArray(raw.suppliers) || raw.suppliers.length===0) &&
      (!Array.isArray(raw.supplierTransactions) || raw.supplierTransactions.length===0) &&
      (!Array.isArray(raw.supplierPayments) || raw.supplierPayments.length===0) &&
      (!Array.isArray(raw.swiftAccounts) || raw.swiftAccounts.every(a=>!Array.isArray(a?.operations)||a.operations.length===0)) &&
      (!Array.isArray(raw.bankAccounts) || raw.bankAccounts.every(a=>!Array.isArray(a?.operations)||a.operations.length===0)) &&
      (!Array.isArray(raw.ttAccounts) || raw.ttAccounts.every(a=>!Array.isArray(a?.operations)||a.operations.length===0)) &&
      (!Array.isArray(raw.swiftOperations) || raw.swiftOperations.length===0)
    );
  }

  function migrateAndNormalize(raw){
    const now=new Date().toISOString();
    const normalizeParty=(item,prefix)=>({
      id:item?.id||makeId(prefix),
      nom:normalizeName(item?.nom||item?.name||''),
      telephone:String(item?.telephone||item?.phone||'').trim(),
      email:String(item?.email||'').trim(),
      adresse:String(item?.adresse||item?.address||'').trim(),
      createdAt:item?.createdAt||now,
      updatedAt:item?.updatedAt||item?.createdAt||now
    });
    const clients=(Array.isArray(raw?.clients)?raw.clients:[]).map(x=>normalizeParty(x,'cli')).filter(x=>x.nom);
    const suppliers=(Array.isArray(raw?.suppliers)?raw.suppliers:[]).map(x=>normalizeParty(x,'four')).filter(x=>x.nom);
    const transactions=(Array.isArray(raw?.transactions)?raw.transactions:[]).map(t=>({
      id:t.id||makeId('txn'), date:t.date||todayISO(), clientId:t.clientId||'', nom:t.nom||'',
      montantUSD:toNumber(t.montantUSD), taux:toNumber(t.taux),
      annulee:!!t.annulee, dateAnnulation:t.dateAnnulation||'',
      createdAt:t.createdAt||now, updatedAt:t.updatedAt||t.createdAt||now
    })).filter(t=>t.clientId && clients.some(c=>c.id===t.clientId));
    const payments=(Array.isArray(raw?.payments)?raw.payments:[]).map(x=>({
      id:x.id||makeId('pay'), clientId:x.clientId||'', date:x.date||todayISO(), montant:round2(x.montant),
      type:toNumber(x.montant)<0?'retrait':'paiement', createdAt:x.createdAt||now, updatedAt:x.updatedAt||x.createdAt||now
    })).filter(x=>x.clientId && clients.some(c=>c.id===x.clientId) && Math.abs(x.montant)>0.009);
    const supplierTransactions=(Array.isArray(raw?.supplierTransactions)?raw.supplierTransactions:[]).map(t=>({
      id:t.id||makeId('stxn'), date:t.date||todayISO(), supplierId:t.supplierId||'', nom:t.nom||'',
      montantUSD:toNumber(t.montantUSD), taux:toNumber(t.taux),
      annulee:!!t.annulee, dateAnnulation:t.dateAnnulation||'',
      createdAt:t.createdAt||now, updatedAt:t.updatedAt||t.createdAt||now
    })).filter(t=>t.supplierId && suppliers.some(c=>c.id===t.supplierId));
    const supplierPayments=(Array.isArray(raw?.supplierPayments)?raw.supplierPayments:[]).map(x=>({
      id:x.id||makeId('spay'), supplierId:x.supplierId||'', date:x.date||todayISO(), montant:round2(x.montant),
      type:toNumber(x.montant)<0?'retrait':'paiement', createdAt:x.createdAt||now, updatedAt:x.updatedAt||x.createdAt||now
    })).filter(x=>x.supplierId && suppliers.some(c=>c.id===x.supplierId) && Math.abs(x.montant)>0.009);
    const normalizeSwiftOperations=(ops)=>((Array.isArray(ops)?ops:[]).map(x=>({
      id:x.id||makeId('swf'), date:x.date||todayISO(), type:x.type==='paiement'?'paiement':'transaction',
      nom:normalizeName(x.nom||x.name||''), usd:round2(x.usd), taux:toNumber(x.taux), montantPaye:round2(x.montantPaye),
      annulee:x.type==='transaction'&&!!x.annulee, dateAnnulation:x.type==='transaction'?(x.dateAnnulation||''):'',
      createdAt:x.createdAt||now, updatedAt:x.updatedAt||x.createdAt||now
    })).filter(x=>x.type==='paiement'?x.montantPaye>0:x.usd>0&&x.taux>0));
    let swiftAccounts=(Array.isArray(raw?.swiftAccounts)?raw.swiftAccounts:[]).map((a,i)=>{
      const adjustment=toNumber(a?.adjustment);
      return {
        id:a?.id||makeId('swacc'),
        name:normalizeName(a?.name||a?.nom||`Swift ${i+1}`)||`Swift ${i+1}`,
        adjustment:adjustment>=0?adjustment:4,
        operations:normalizeSwiftOperations(a?.operations),
        createdAt:a?.createdAt||now,updatedAt:a?.updatedAt||a?.createdAt||now
      };
    });
    if(!swiftAccounts.length){
      const adjustment=toNumber(raw?.swiftSettings?.adjustment);
      swiftAccounts=[{id:'swift_default_ibrahim',name:'Swift Ibrahim_Dubai',adjustment:adjustment>=0?adjustment:4,operations:normalizeSwiftOperations(raw?.swiftOperations),createdAt:now,updatedAt:now}];
    }
    const normalizeBankOperations=(ops)=>((Array.isArray(ops)?ops:[]).map(x=>({
      id:x.id||makeId('bnkop'),date:x.date||todayISO(),nom:normalizeName(x.nom||x.name||''),
      usd:round2(x.usd),taux:toNumber(x.taux),fait:!!x.fait,annulee:!!x.annulee,dateAnnulation:x.annulee?(x.dateAnnulation||''):'',
      createdAt:x.createdAt||now,updatedAt:x.updatedAt||x.createdAt||now
    })).filter(x=>x.usd>0&&x.taux>0));
    let bankAccounts=(Array.isArray(raw?.bankAccounts)?raw.bankAccounts:[]).map((a,i)=>({
      id:a?.id||makeId('bnkacc'),name:normalizeName(a?.name||a?.nom||`Banque ${i+1}`)||`Banque ${i+1}`,
      operations:normalizeBankOperations(a?.operations),createdAt:a?.createdAt||now,updatedAt:a?.updatedAt||a?.createdAt||now
    }));
    const normalizeTTOperations=(ops)=>((Array.isArray(ops)?ops:[]).map(x=>({
      id:x.id||makeId('ttop'),date:x.date||todayISO(),nom:normalizeName(x.nom||x.name||''),
      usd:round2(x.usd),tauxX:toNumber(x.tauxX??x.taux_x??x.x),tauxY:toNumber(x.tauxY??x.taux_y??x.y),
      fait:!!x.fait,annulee:!!x.annulee,dateAnnulation:x.annulee?(x.dateAnnulation||''):'',
      createdAt:x.createdAt||now,updatedAt:x.updatedAt||x.createdAt||now
    })).filter(x=>x.usd>0&&x.tauxX>0&&x.tauxY>0));
    let ttAccounts=(Array.isArray(raw?.ttAccounts)?raw.ttAccounts:[]).map((a,i)=>({
      id:a?.id||makeId('ttacc'),name:normalizeName(a?.name||a?.nom||`Compte TT ${i+1}`)||`Compte TT ${i+1}`,
      operations:normalizeTTOperations(a?.operations),createdAt:a?.createdAt||now,updatedAt:a?.updatedAt||a?.createdAt||now
    }));
    const rawSettings=raw?.appSettings||{};
    const appSettings={
      siteName:normalizeName(rawSettings.siteName||rawSettings.site_name||'BadenyaTransfert')||'BadenyaTransfert',
      currency:String(rawSettings.currency||'FCFA').trim().toUpperCase().slice(0,20)||'FCFA'
    };
    return {appSettings,clients,transactions,payments,suppliers,supplierTransactions,supplierPayments,swiftAccounts,bankAccounts,ttAccounts};
  }

  async function loadData(){
    state.loading = true;
    renderAll();
    try{
      const response = await apiRequest('GET');
      const raw = response.data || {clients:[], transactions:[], payments:[], suppliers:[], supplierTransactions:[], supplierPayments:[], swiftAccounts:[], bankAccounts:[], ttAccounts:[]};
      state.serverRevision = Math.max(1, Number(raw.revision || 1));

      const normalized = migrateAndNormalize(raw);
      state.appSettings = normalized.appSettings;
      state.clients = normalized.clients;
      state.transactions = normalized.transactions;
      state.payments = normalized.payments;
      state.suppliers = normalized.suppliers;
      state.supplierTransactions = normalized.supplierTransactions;
      state.supplierPayments = normalized.supplierPayments;
      state.swiftAccounts = normalized.swiftAccounts;
      state.bankAccounts = normalized.bankAccounts;
      state.ttAccounts = normalized.ttAccounts;
      state.selectedBankAccountId = state.bankAccounts.some(a=>a.id===state.selectedBankAccountId)?state.selectedBankAccountId:(state.bankAccounts[0]?.id||'');
      state.selectedTTAccountId = state.ttAccounts.some(a=>a.id===state.selectedTTAccountId)?state.selectedTTAccountId:(state.ttAccounts[0]?.id||'');
      state.selectedSwiftAccountId = state.swiftAccounts.some(a=>a.id===state.selectedSwiftAccountId)?state.selectedSwiftAccountId:(state.swiftAccounts[0]?.id||'');
      state.storageAvailable = true;

    }catch(err){
      state.appSettings = {siteName:'BadenyaTransfert',currency:'FCFA'};
      state.serverRevision = 1;
      state.clients = [];
      state.transactions = [];
      state.payments = [];
      state.suppliers = [];
      state.supplierTransactions = [];
      state.supplierPayments = [];
      state.bankAccounts = [];
      state.ttAccounts = [];
      state.selectedBankAccountId = '';
      state.selectedTTAccountId = '';
      state.swiftAccounts = [{id:'swift_default_ibrahim',name:'Swift Ibrahim_Dubai',adjustment:4,operations:[],createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()}];
      state.selectedSwiftAccountId = state.swiftAccounts[0].id;
      state.storageAvailable = false;
      showToast('Connexion à la base impossible : '+(err?.message || 'erreur inconnue'), 'error');
    }finally{
      state.loading = false;
      applyRouteFromHash();
      renderAll();
    }
  }

  async function persist(showError=true){
    const payload = {
      version:9,
      revision:state.serverRevision,
      appSettings:state.appSettings,
      clients:state.clients,
      transactions:state.transactions,
      payments:state.payments,
      suppliers:state.suppliers,
      supplierTransactions:state.supplierTransactions,
      supplierPayments:state.supplierPayments,
      swiftAccounts:state.swiftAccounts,
      bankAccounts:state.bankAccounts,
      ttAccounts:state.ttAccounts,
      swiftOperations:currentSwiftAccount()?.operations||[],
      swiftSettings:{adjustment:swiftAdjustment()}
    };
    try{
      const saved=await apiRequest('POST', payload);
      state.serverRevision=Math.max(1,Number(saved.revision||state.serverRevision));
      state.storageAvailable = true;
      return true;
    }catch(err){
      state.storageAvailable = false;
      if(err?.status===409){
        if(showError)showToast('Conflit de modification : rechargez la page pour récupérer les données les plus récentes.','error');
      }else if(showError){
        showToast("Impossible d'enregistrer dans MySQL : "+(err?.message || 'erreur inconnue'), 'error');
      }
      return false;
    }
  }

  /* ============================================================
     3. CLIENTS, TRANSACTIONS & PAIEMENTS
     ============================================================ */
  function getClient(id){ return state.clients.find(c => c.id === id) || null; }
  function getTransaction(id){ return state.transactions.find(t => t.id === id) || null; }
  function clientName(t){ return getClient(t.clientId)?.nom || t.nom || 'Client'; }

  function createClient(data){
    const nom = normalizeName(data.nom);
    if(!nom) return {ok:false, message:'Le nom du client est obligatoire.'};
    const duplicate = state.clients.find(c => clientKey(c.nom) === clientKey(nom));
    if(duplicate) return {ok:false, message:'Ce client existe déjà.', client:duplicate};
    const client = {
      id: makeId('cli'), nom,
      telephone: String(data.telephone || '').trim(),
      email: String(data.email || '').trim(),
      adresse: String(data.adresse || '').trim(),
      createdAt: new Date().toISOString()
    };
    state.clients.push(client);
    return {ok:true, client};
  }

  function updateClient(clientId,data){
    const client=getClient(clientId);
    if(!client) return {ok:false,message:'Client introuvable.'};
    const nom=normalizeName(data.nom);
    if(!nom) return {ok:false,message:'Le nom du client est obligatoire.'};
    const duplicate=state.clients.find(c=>c.id!==clientId && clientKey(c.nom)===clientKey(nom));
    if(duplicate) return {ok:false,message:'Un autre client porte déjà ce nom.'};
    client.nom=nom;
    client.telephone=String(data.telephone||'').trim();
    client.email=String(data.email||'').trim();
    client.adresse=String(data.adresse||'').trim();
    client.updatedAt=new Date().toISOString();
    state.transactions.filter(t=>t.clientId===clientId).forEach(t=>{t.nom=nom;t.updatedAt=new Date().toISOString();});
    return {ok:true,client};
  }

  function clientTotals(clientId){
    const txs = state.transactions.filter(t => t.clientId === clientId);
    let totalUSD=0,totalFCFA=0;
    txs.forEach(t => {
      if(t.annulee) return;
      const fcfa = computeFCFA(t.montantUSD,t.taux);
      totalUSD += toNumber(t.montantUSD);
      totalFCFA += fcfa;
    });
    const totalPaye = round2(state.payments.filter(p=>p.clientId===clientId).reduce((s,p)=>s+toNumber(p.montant),0));
    return {
      transactions:txs,
      totalUSD:round2(totalUSD), totalFCFA:round2(totalFCFA), totalPaye,
      totalRestant:round2(totalFCFA-totalPaye)
    };
  }

  function aggregateByClient(){
    return state.clients.map(c => ({id:c.id, key:c.id, nom:c.nom, client:c, ...clientTotals(c.id)}));
  }

  function validateTransactionInput(data){
    const errors = {};
    if(!data.date) errors.date = 'La date est obligatoire.';
    if(!data.clientId || !getClient(data.clientId)) errors.clientId = 'Sélectionnez un client.';
    if(toNumber(data.montantUSD) <= 0) errors.montantUSD = 'Le montant USD doit être supérieur à 0.';
    if(toNumber(data.taux) <= 0) errors.taux = 'Le taux doit être supérieur à 0.';
    if(data.montantPaye !== '' && toNumber(data.montantPaye) < 0) errors.montantPaye = 'Le montant payé ne peut pas être négatif.';
    return {valid:Object.keys(errors).length===0, errors};
  }

  function upsertTransaction(data, editingId){
    const client = getClient(data.clientId);
    if(!client) return false;
    if(editingId){
      const t = getTransaction(editingId);
      if(!t) return false;
      t.date=data.date; t.clientId=client.id; t.nom=client.nom;
      t.montantUSD=toNumber(data.montantUSD); t.taux=toNumber(data.taux);
      t.updatedAt=new Date().toISOString();
      return true;
    }
    const tx = {
      id:makeId('txn'), date:data.date, clientId:client.id, nom:client.nom,
      montantUSD:toNumber(data.montantUSD), taux:toNumber(data.taux),
      annulee:false, dateAnnulation:'',
      createdAt:new Date().toISOString(), updatedAt:new Date().toISOString()
    };
    state.transactions.push(tx);
    return true;
  }

  function deleteTransaction(id){ state.transactions = state.transactions.filter(t => t.id !== id); }
  function toggleTransactionCancellation(id){
    const t=getTransaction(id);if(!t)return false;
    t.annulee=!t.annulee;
    t.dateAnnulation=t.annulee?todayISO():'';
    t.updatedAt=new Date().toISOString();
    return true;
  }

  function getPayment(id){ return state.payments.find(p=>p.id===id) || null; }

  function paymentCapacity(clientId, excludedPaymentId=''){
    const totals = clientTotals(clientId);
    const paidWithoutCurrent = round2(state.payments
      .filter(p=>p.clientId===clientId && p.id!==excludedPaymentId)
      .reduce((sum,p)=>sum+toNumber(p.montant),0));
    return round2(totals.totalFCFA-paidWithoutCurrent);
  }

  function accountBalanceLabel(solde){
    const v=round2(solde);
    if(v > 0.009) return 'Reste à payer : ' + formatFCFA(v);
    if(v < -0.009) return 'On doit au client : ' + formatFCFA(Math.abs(v));
    return 'Compte réglé : ' + formatFCFA(0);
  }

  function accountBalanceHTML(solde){
    const v=round2(solde);
    const style=v>0.009?'color:var(--red);font-weight:600;':v<-0.009?'color:var(--gold);font-weight:600;':'color:var(--green);font-weight:600;';
    return `<span style="${style}">${esc(accountBalanceLabel(v))}</span>`;
  }

  function validatePaymentInput(data, paymentId=''){
    if(!data.clientId || !getClient(data.clientId)) return {ok:false,message:'Sélectionnez un client.'};
    if(!data.date) return {ok:false,message:'La date est obligatoire.'};
    const montant = round2(data.montant);
    if(Math.abs(montant) <= 0.009) return {ok:false,message:'Le montant ne peut pas être égal à 0.'};
    return {ok:true,montant};
  }

  function addPayment(data){
    const check = validatePaymentInput(data);
    if(!check.ok) return check;
    const payment = {
      id:makeId('pay'), clientId:data.clientId, date:data.date || todayISO(), montant:check.montant,
      type:check.montant < 0 ? 'retrait' : 'paiement',
      createdAt:new Date().toISOString(), updatedAt:new Date().toISOString()
    };
    state.payments.push(payment);
    return {ok:true,payment};
  }

  function updatePayment(paymentId,data){
    const payment = getPayment(paymentId);
    if(!payment) return {ok:false,message:'Paiement introuvable.'};
    const check = validatePaymentInput(data,paymentId);
    if(!check.ok) return check;
    payment.clientId=data.clientId;
    payment.date=data.date || todayISO();
    payment.montant=check.montant;
    payment.type=check.montant < 0 ? 'retrait' : 'paiement';
    payment.updatedAt=new Date().toISOString();
    return {ok:true,payment};
  }

  function deletePayment(paymentId){
    const before=state.payments.length;
    state.payments=state.payments.filter(p=>p.id!==paymentId);
    return state.payments.length<before;
  }

  function allPayments(){
    const annotated=[];
    state.clients.forEach(client=>{
      clientLedger(client.id).forEach(entry=>{
        if(entry.kind==='payment'){
          const p=getPayment(entry.id);
          if(p) annotated.push({...p,clientNom:client.nom,restantApres:entry.soldeCompte});
        }
      });
    });
    return annotated.sort((a,b)=> a.date!==b.date ? (a.date<b.date?1:-1) : (b.createdAt||'').localeCompare(a.createdAt||''));
  }

  function sortedTransactions(list){
    return [...list].sort((a,b)=>a.date!==b.date?(a.date<b.date?1:-1):(b.createdAt||'').localeCompare(a.createdAt||''));
  }

  function unpaidTransactions(clientId){
    return sortedTransactions(state.transactions.filter(t=>t.clientId===clientId && computeRestant(computeFCFA(t.montantUSD,t.taux),t.montantPaye)>0.009)).reverse();
  }

  /* ============================================================
     3B. FOURNISSEURS, TRANSACTIONS & PAIEMENTS FOURNISSEURS
     ============================================================ */
  function getSupplier(id){ return state.suppliers.find(s=>s.id===id) || null; }
  function getSupplierTransaction(id){ return state.supplierTransactions.find(t=>t.id===id) || null; }
  function getSupplierPayment(id){ return state.supplierPayments.find(p=>p.id===id) || null; }
  function supplierName(t){ return getSupplier(t.supplierId)?.nom || t.nom || 'Fournisseur'; }

  function createSupplier(data){
    const nom=normalizeName(data.nom);
    if(!nom) return {ok:false,message:'Le nom du fournisseur est obligatoire.'};
    const duplicate=state.suppliers.find(s=>clientKey(s.nom)===clientKey(nom));
    if(duplicate) return {ok:false,message:'Ce fournisseur existe déjà.',supplier:duplicate};
    const supplier={
      id:makeId('four'), nom,
      telephone:String(data.telephone||'').trim(),
      email:String(data.email||'').trim(),
      adresse:String(data.adresse||'').trim(),
      createdAt:new Date().toISOString(), updatedAt:new Date().toISOString()
    };
    state.suppliers.push(supplier);
    return {ok:true,supplier};
  }

  function updateSupplier(supplierId,data){
    const supplier=getSupplier(supplierId);
    if(!supplier) return {ok:false,message:'Fournisseur introuvable.'};
    const nom=normalizeName(data.nom);
    if(!nom) return {ok:false,message:'Le nom du fournisseur est obligatoire.'};
    const duplicate=state.suppliers.find(s=>s.id!==supplierId && clientKey(s.nom)===clientKey(nom));
    if(duplicate) return {ok:false,message:'Un autre fournisseur porte déjà ce nom.'};
    supplier.nom=nom;
    supplier.telephone=String(data.telephone||'').trim();
    supplier.email=String(data.email||'').trim();
    supplier.adresse=String(data.adresse||'').trim();
    supplier.updatedAt=new Date().toISOString();
    state.supplierTransactions.filter(t=>t.supplierId===supplierId).forEach(t=>{t.nom=nom;t.updatedAt=new Date().toISOString();});
    return {ok:true,supplier};
  }

  function supplierTotals(supplierId){
    const txs=state.supplierTransactions.filter(t=>t.supplierId===supplierId);
    let totalUSD=0,totalFCFA=0;
    txs.forEach(t=>{
      if(t.annulee)return;
      totalUSD+=toNumber(t.montantUSD);
      totalFCFA+=computeFCFA(t.montantUSD,t.taux);
    });
    const totalPaye=round2(state.supplierPayments.filter(p=>p.supplierId===supplierId).reduce((s,p)=>s+toNumber(p.montant),0));
    return {
      transactions:txs,
      totalUSD:round2(totalUSD), totalFCFA:round2(totalFCFA), totalPaye,
      totalRestant:round2(totalFCFA-totalPaye)
    };
  }

  function aggregateBySupplier(){
    return state.suppliers.map(s=>({id:s.id,key:s.id,nom:s.nom,supplier:s,...supplierTotals(s.id)}));
  }

  function supplierAccountBalanceLabel(solde){
    const v=round2(solde);
    if(v>0.009) return 'Reste à payer au fournisseur : '+formatFCFA(v);
    if(v<-0.009) return 'Le fournisseur nous doit : '+formatFCFA(Math.abs(v));
    return 'Compte réglé : '+formatFCFA(0);
  }

  function supplierAccountBalanceHTML(solde){
    const v=round2(solde);
    const style=v>0.009?'color:var(--red);font-weight:600;':v<-0.009?'color:var(--gold);font-weight:600;':'color:var(--green);font-weight:600;';
    return `<span style="${style}">${esc(supplierAccountBalanceLabel(v))}</span>`;
  }

  function validateSupplierTransactionInput(data){
    const errors={};
    if(!data.date) errors.date='La date est obligatoire.';
    if(!data.supplierId || !getSupplier(data.supplierId)) errors.supplierId='Sélectionnez un fournisseur.';
    if(toNumber(data.montantUSD)<=0) errors.montantUSD='Le montant USD doit être supérieur à 0.';
    if(toNumber(data.taux)<=0) errors.taux='Le taux doit être supérieur à 0.';
    if(data.montantPaye!=='' && toNumber(data.montantPaye)<0) errors.montantPaye='Le montant payé ne peut pas être négatif.';
    return {valid:Object.keys(errors).length===0,errors};
  }

  function upsertSupplierTransaction(data,editingId=''){
    const supplier=getSupplier(data.supplierId);
    if(!supplier) return false;
    if(editingId){
      const t=getSupplierTransaction(editingId);
      if(!t) return false;
      t.date=data.date;t.supplierId=supplier.id;t.nom=supplier.nom;
      t.montantUSD=toNumber(data.montantUSD);t.taux=toNumber(data.taux);t.updatedAt=new Date().toISOString();
      return true;
    }
    const tx={
      id:makeId('stxn'),date:data.date,supplierId:supplier.id,nom:supplier.nom,
      montantUSD:toNumber(data.montantUSD),taux:toNumber(data.taux),
      annulee:false,dateAnnulation:'',
      createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()
    };
    state.supplierTransactions.push(tx);
    return true;
  }

  function deleteSupplierTransaction(id){ state.supplierTransactions=state.supplierTransactions.filter(t=>t.id!==id); }
  function toggleSupplierTransactionCancellation(id){
    const t=getSupplierTransaction(id);if(!t)return false;
    t.annulee=!t.annulee;
    t.dateAnnulation=t.annulee?todayISO():'';
    t.updatedAt=new Date().toISOString();
    return true;
  }

  function supplierPaymentCapacity(supplierId,excludedPaymentId=''){
    const totals=supplierTotals(supplierId);
    const paidWithoutCurrent=round2(state.supplierPayments
      .filter(p=>p.supplierId===supplierId && p.id!==excludedPaymentId)
      .reduce((sum,p)=>sum+toNumber(p.montant),0));
    return round2(totals.totalFCFA-paidWithoutCurrent);
  }

  function validateSupplierPaymentInput(data,paymentId=''){
    if(!data.supplierId || !getSupplier(data.supplierId)) return {ok:false,message:'Sélectionnez un fournisseur.'};
    if(!data.date) return {ok:false,message:'La date est obligatoire.'};
    const montant=round2(data.montant);
    if(Math.abs(montant)<=0.009) return {ok:false,message:'Le montant ne peut pas être égal à 0.'};
    return {ok:true,montant};
  }

  function addSupplierPayment(data){
    const check=validateSupplierPaymentInput(data);
    if(!check.ok) return check;
    const payment={
      id:makeId('spay'),supplierId:data.supplierId,date:data.date||todayISO(),montant:check.montant,
      type:check.montant<0?'retrait':'paiement',createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()
    };
    state.supplierPayments.push(payment);
    return {ok:true,payment};
  }

  function updateSupplierPayment(paymentId,data){
    const payment=getSupplierPayment(paymentId);
    if(!payment) return {ok:false,message:'Paiement fournisseur introuvable.'};
    const check=validateSupplierPaymentInput(data,paymentId);
    if(!check.ok) return check;
    payment.supplierId=data.supplierId;payment.date=data.date||todayISO();payment.montant=check.montant;
    payment.type=check.montant<0?'retrait':'paiement';payment.updatedAt=new Date().toISOString();
    return {ok:true,payment};
  }

  function deleteSupplierPayment(paymentId){
    const before=state.supplierPayments.length;
    state.supplierPayments=state.supplierPayments.filter(p=>p.id!==paymentId);
    return state.supplierPayments.length<before;
  }

  function supplierLedger(supplierId){
    const entries=[];
    state.supplierTransactions.filter(t=>t.supplierId===supplierId).forEach(t=>{
      entries.push({
        kind:'transaction',id:t.id,date:t.date,createdAt:t.createdAt||'',
        montantUSD:toNumber(t.montantUSD),taux:toNumber(t.taux),montantFCFA:computeFCFA(t.montantUSD,t.taux),
        annulee:!!t.annulee,dateAnnulation:t.dateAnnulation||''
      });
    });
    state.supplierPayments.filter(p=>p.supplierId===supplierId).forEach(p=>{
      entries.push({
        kind:'payment',id:p.id,date:p.date,createdAt:p.createdAt||'',montant:toNumber(p.montant),
        type:toNumber(p.montant)<0?'retrait':'paiement'
      });
    });
    entries.sort((a,b)=>{
      if(a.date!==b.date) return a.date<b.date?-1:1;
      const createdCompare=(a.createdAt||'').localeCompare(b.createdAt||'');
      if(createdCompare!==0) return createdCompare;
      if(a.kind!==b.kind) return a.kind==='transaction'?-1:1;
      return String(a.id).localeCompare(String(b.id));
    });
    let solde=0;
    return entries.map(entry=>{
      if(entry.kind==='transaction'){ if(!entry.annulee) solde=round2(solde+entry.montantFCFA); }
      else solde=round2(solde-entry.montant);
      return {...entry,soldeCompte:solde,restantApres:solde};
    });
  }


  /* ============================================================
     4. COMPOSANTS DE RENDU
     ============================================================ */
  function iconPlusSmall(){return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>';}
  function iconAlertSmall(){return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 L22 20 L2 20 Z"/><line x1="12" y1="9" x2="12" y2="14"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';}
  function iconCoins(){return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v6c0 1.66 3.13 3 7 3s7-1.34 7-3V6"/><path d="M5 12v6c0 1.66 3.13 3 7 3s7-1.34 7-3v-6"/></svg>';}
  function iconEdit(){return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20l4-1 11-11-3-3L5 16l-1 4z"/><line x1="14" y1="4" x2="17" y2="7"/></svg>';}
  function iconTrash(){return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="7" x2="20" y2="7"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg>';}

  function emptyState(title,sub){return `<div class="empty-state"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="3" y="3" width="18" height="18" rx="3"/><line x1="8" y1="12" x2="16" y2="12"/></svg><div class="title">${esc(title)}</div><div>${esc(sub)}</div></div>`;}
  function paginationMeta(totalItems,page,pageSize){
    const totalPages=Math.max(1,Math.ceil(totalItems/pageSize));
    const safePage=Math.min(Math.max(1,Number(page)||1),totalPages);
    const start=(safePage-1)*pageSize;
    return {page:safePage,totalPages,start,end:Math.min(start+pageSize,totalItems)};
  }
  function renderPagination(totalItems,page,pageSize,action){
    if(totalItems<=pageSize) return '';
    const meta=paginationMeta(totalItems,page,pageSize);
    const buttons=[];
    buttons.push(`<button type="button" class="page-btn" data-action="${action}" data-page="${meta.page-1}" ${meta.page===1?'disabled':''} title="Page précédente">‹</button>`);
    let from=Math.max(1,meta.page-2),to=Math.min(meta.totalPages,meta.page+2);
    if(meta.page<=3) to=Math.min(meta.totalPages,5);
    if(meta.page>=meta.totalPages-2) from=Math.max(1,meta.totalPages-4);
    for(let i=from;i<=to;i++) buttons.push(`<button type="button" class="page-btn ${i===meta.page?'active':''}" data-action="${action}" data-page="${i}">${i}</button>`);
    buttons.push(`<button type="button" class="page-btn" data-action="${action}" data-page="${meta.page+1}" ${meta.page===meta.totalPages?'disabled':''} title="Page suivante">›</button>`);
    return `<div class="pagination"><span class="pagination-info">Page ${meta.page} sur ${meta.totalPages}</span>${buttons.join('')}</div>`;
  }
  function wrapTableInScroll(container){container.querySelectorAll('table').forEach(t=>{if(t.parentElement.classList.contains('table-scroll'))return;const w=document.createElement('div');w.className='table-scroll';t.parentNode.insertBefore(w,t);w.appendChild(t);});}
  function statusBadge(fcfa,paye){const s=statusOf(fcfa,paye);const l=s==='regle'?'Réglé':s==='partiel'?'Partiel':'Non réglé';return `<span class="badge badge-${s}">${l}</span>`;}

  function renderTableRows(list){
    const rows=list.map(t=>{const fcfa=computeFCFA(t.montantUSD,t.taux), restant=t.annulee?0:computeRestant(fcfa,t.montantPaye);return `<tr class="${t.annulee?'transaction-cancelled':''}">
      <td class="mono">${formatDateFR(t.date)}</td><td class="client-cell">${esc(clientName(t))}</td>
      <td class="mono num">${formatUSD(t.montantUSD)}</td><td class="mono num">${formatTaux(t.taux)}</td>
      <td class="mono num">${formatFCFANumber(fcfa)}</td><td class="mono num">${formatFCFA(t.montantPaye)}</td><td class="mono num">${t.annulee?'—':formatFCFA(restant)}</td>
      <td>${t.annulee?'<span class="badge badge-non_regle">Annulée</span>':statusBadge(fcfa,t.montantPaye)}</td><td class="cancel-date">${t.annulee?formatDateFR(t.dateAnnulation):'—'}</td><td><div class="row-actions">
      <button class="icon-btn ${t.annulee?'restore-tx':'cancel-tx'}" data-action="toggle-transaction-cancel" data-id="${t.id}" title="${t.annulee?'Réactiver la transaction':'Annuler la transaction'}">${t.annulee?'↺':'✕'}</button>
      <button class="icon-btn" data-action="edit" data-id="${t.id}" title="Modifier">${iconEdit()}</button>
      </div></td></tr>`;}).join('');
    return `<table><thead><tr><th>Date</th><th>Client</th><th class="num">USD</th><th class="num">Taux</th><th class="num">Transaction FCFA</th><th class="num">Payé</th><th class="num">Restant</th><th>Statut</th><th>Annulée le</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  function renderPaymentTable(payments){
    const rows=payments.map(p=>{
      const isRetrait=toNumber(p.montant)<0;
      const typeLabel=isRetrait?'Retrait':'Paiement';
      const typeBadge=isRetrait?'badge-non_regle':'badge-regle';
      return `<tr>
      <td class="mono">${formatDateFR(p.date)}</td>
      <td class="client-cell">${esc(p.clientNom)}</td>
      <td><span class="badge ${typeBadge}">${typeLabel}</span></td>
      <td class="mono num" style="font-weight:600;${isRetrait?'color:var(--red);':'color:var(--green);'}">${formatFCFA(p.montant)}</td>
      <td class="mono num">${accountBalanceHTML(p.restantApres)}</td>
      <td><div class="row-actions">
        <button class="icon-btn" data-action="edit-payment" data-payment-id="${p.id}" title="Modifier ce mouvement">${iconEdit()}</button>
        <button class="icon-btn del" data-action="delete-payment" data-payment-id="${p.id}" title="Supprimer ce mouvement">${iconTrash()}</button>
      </div></td>
    </tr>`}).join('');
    return `<table><thead><tr><th>Date</th><th>Client</th><th>Type</th><th class="num">Montant FCFA</th><th class="num">Solde après mouvement</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  /* ============================================================
     5. VUES
     ============================================================ */
  function renderDashboard(){
    const el=document.getElementById('view-dashboard');
    const clientGroups=aggregateByClient();
    const supplierGroups=aggregateBySupplier();
    const clientActiveTx=state.transactions.filter(t=>!t.annulee);
    const supplierActiveTx=state.supplierTransactions.filter(t=>!t.annulee);
    const clientDue=round2(clientGroups.reduce((sum,g)=>sum+g.totalFCFA,0));
    const clientRemaining=round2(clientGroups.reduce((sum,g)=>sum+Math.max(0,g.totalRestant),0));
    const clientUnpaid=clientGroups.filter(g=>g.totalRestant>0.009);
    const supplierDue=round2(supplierGroups.reduce((sum,g)=>sum+g.totalFCFA,0));
    const supplierRemaining=round2(supplierGroups.reduce((sum,g)=>sum+Math.max(0,g.totalRestant),0));
    const supplierUnpaid=supplierGroups.filter(g=>g.totalRestant>0.009);

    let swiftDue=0,swiftPaid=0,swiftOps=0;
    state.swiftAccounts.forEach(account=>{
      const adjustment=Math.max(0,toNumber(account.adjustment??4));
      (account.operations||[]).forEach(op=>{
        swiftOps++;
        if(op.type==='transaction' && !op.annulee){
          const usd=toNumber(op.usd),taux=toNumber(op.taux),den=taux-adjustment;
          if(usd>0&&taux>0&&den>0)swiftDue=round2(swiftDue+((usd*taux)/den));
        }else if(op.type==='paiement')swiftPaid=round2(swiftPaid+toNumber(op.montantPaye));
      });
    });
    const swiftRemaining=round2(swiftDue-swiftPaid);

    let bankFCFA=0,bankUSD=0,bankOps=0,bankDone=0;
    state.bankAccounts.forEach(account=>{
      (account.operations||[]).forEach(op=>{
        bankOps++;
        if(op.annulee)return;
        bankFCFA=round2(bankFCFA+(toNumber(op.usd)*toNumber(op.taux)));
        bankUSD=round2(bankUSD+toNumber(op.usd));
        if(op.fait)bankDone++;
      });
    });
    let ttFCFA=0,ttUSD=0,ttOps=0,ttDone=0;
    state.ttAccounts.forEach(account=>{
      (account.operations||[]).forEach(op=>{
        ttOps++;
        if(op.annulee)return;
        const y=toNumber(op.tauxY),rate=y>0?toNumber(op.tauxX)/y:0;
        ttFCFA=round2(ttFCFA+(toNumber(op.usd)*rate));
        ttUSD=round2(ttUSD+toNumber(op.usd));
        if(op.fait)ttDone++;
      });
    });

    const recent=sortedTransactions(state.transactions).slice(0,5);
    el.innerHTML=`${!state.storageAvailable?`<div class="banner">${iconAlertSmall()}<span>Le stockage persistant est indisponible. Les données peuvent ne pas être conservées.</span></div>`:''}
      <div class="panel"><div class="panel-head"><h2>Clients</h2></div><div class="summary-row">
        <div class="stat-card"><div class="stat-label">Nombre de clients</div><div class="stat-value">${state.clients.length}</div></div>
        <div class="stat-card"><div class="stat-label">Transactions actives</div><div class="stat-value">${clientActiveTx.length}</div></div>
        <div class="stat-card"><div class="stat-label">Total dû</div><div class="stat-value gold">${formatFCFA(clientDue)}</div></div>
        <div class="stat-card"><div class="stat-label">Reste à percevoir</div><div class="stat-value red">${formatFCFA(clientRemaining)}</div></div>
      </div></div>
      <div class="panel"><div class="panel-head"><h2>Fournisseurs</h2></div><div class="summary-row">
        <div class="stat-card"><div class="stat-label">Nombre de fournisseurs</div><div class="stat-value">${state.suppliers.length}</div></div>
        <div class="stat-card"><div class="stat-label">Transactions actives</div><div class="stat-value">${supplierActiveTx.length}</div></div>
        <div class="stat-card"><div class="stat-label">Total dû</div><div class="stat-value gold">${formatFCFA(supplierDue)}</div></div>
        <div class="stat-card"><div class="stat-label">Reste à payer</div><div class="stat-value red">${formatFCFA(supplierRemaining)}</div></div>
      </div></div>
      <div class="panel"><div class="panel-head"><h2>Swift</h2></div><div class="summary-row">
        <div class="stat-card"><div class="stat-label">Comptes Swift</div><div class="stat-value">${state.swiftAccounts.length}</div></div>
        <div class="stat-card"><div class="stat-label">Mouvements</div><div class="stat-value">${swiftOps}</div></div>
        <div class="stat-card"><div class="stat-label">Total Mt_dû</div><div class="stat-value gold">${formatFCFANumber(swiftDue)}</div></div>
        <div class="stat-card"><div class="stat-label">Restant global</div><div class="stat-value ${swiftRemaining>0.009?'red':swiftRemaining<-.009?'green':''}">${formatFCFANumber(swiftRemaining)}</div></div>
      </div></div>
      <div class="panel"><div class="panel-head"><h2>Banque</h2></div><div class="summary-row">
        <div class="stat-card"><div class="stat-label">Banques</div><div class="stat-value">${state.bankAccounts.length}</div></div>
        <div class="stat-card"><div class="stat-label">Opérations</div><div class="stat-value">${bankOps}</div></div>
        <div class="stat-card"><div class="stat-label">Total FCFA</div><div class="stat-value gold">${formatFCFA(bankFCFA)}</div></div>
        <div class="stat-card"><div class="stat-label">Total USD</div><div class="stat-value">${toNumber(bankUSD).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</div></div>
      </div></div>
      <div class="panel"><div class="panel-head"><h2>Compte TT</h2></div><div class="summary-row">
        <div class="stat-card"><div class="stat-label">Comptes TT</div><div class="stat-value">${state.ttAccounts.length}</div></div>
        <div class="stat-card"><div class="stat-label">Opérations</div><div class="stat-value">${ttOps}</div></div>
        <div class="stat-card"><div class="stat-label">Total HT</div><div class="stat-value gold">${formatFCFANumber(ttFCFA)}</div></div>
        <div class="stat-card"><div class="stat-label">Total TTC</div><div class="stat-value">${toNumber(ttUSD).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</div></div>
      </div></div>
      <div class="panel"><div class="panel-head"><h2>Transactions clients récentes</h2><button class="btn btn-gold btn-sm" data-action="goto-new">${iconPlusSmall()} Nouvelle transaction</button></div>${recent.length?renderTableRows(recent):emptyState('Aucune transaction','Ajoutez une première transaction pour commencer.')}</div>
      ${clientUnpaid.length?`<div class="panel"><div class="panel-head"><h2>Clients non réglés (${clientUnpaid.length})</h2><button class="btn btn-ghost btn-sm" data-action="goto-unpaid">Voir tout</button></div>${renderUnpaidRows(clientUnpaid.slice(0,5))}</div>`:''}
      ${supplierUnpaid.length?`<div class="panel"><div class="panel-head"><h2>Fournisseurs non réglés (${supplierUnpaid.length})</h2><button class="btn btn-ghost btn-sm" data-action="goto-supplier-unpaid">Voir tout</button></div>${renderSupplierUnpaidRows(supplierUnpaid.slice(0,5))}</div>`:''}`;
    wrapTableInScroll(el);
  }

  function renderNewForm(){
    const el=document.getElementById('view-new');
    const editing=state.editingId?getTransaction(state.editingId):null;
    const vals=editing?{date:editing.date,clientId:editing.clientId,montantUSD:editing.montantUSD,taux:editing.taux,montantPaye:''}:{date:todayISO(),clientId:state.formClientId,montantUSD:'',taux:'',montantPaye:''};
    const options=state.clients.slice().sort((a,b)=>a.nom.localeCompare(b.nom)).map(c=>`<option value="${c.id}" data-name="${esc(c.nom.toLowerCase())}" ${vals.clientId===c.id?'selected':''}>${esc(c.nom)}${c.telephone?' — '+esc(c.telephone):''}</option>`).join('');
    el.innerHTML=`<div class="form-layout"><div class="panel"><div class="panel-head"><h2>${editing?'Modifier la transaction':'Nouvelle transaction'}</h2><div class="row-actions">${editing?'<button class="btn btn-ghost btn-sm" data-action="cancel-edit">Annuler</button>':''}${editing?'':`<button class="btn btn-ghost btn-sm" data-action="bulk-client-transactions">Transactions multiples</button>`}<button class="btn btn-gold btn-sm" data-action="new-client">${iconPlusSmall()} Nouveau client</button></div></div>
      ${state.clients.length===0?'<div class="banner">Ajoutez d’abord un client avant de créer une transaction.</div>':''}
      <form id="txnForm" novalidate>
        <div class="field" data-field="date"><label for="f-date">Date</label><input type="date" id="f-date" value="${esc(vals.date)}"><div class="error"></div></div>
        <div class="field" data-field="clientId"><label for="f-client">Client</label><select id="f-client"><option value="">— Sélectionner un client —</option>${options}</select><div class="error"></div></div>
        <div class="row-2"><div class="field" data-field="montantUSD"><label for="f-usd">Montant en USD</label><input type="number" id="f-usd" min="0" step="0.01" placeholder="0.00" value="${vals.montantUSD}"><div class="error"></div></div><div class="field" data-field="taux"><label for="f-taux">Taux</label><input type="number" id="f-taux" min="0" step="0.0001" placeholder="Ex : 610,50" value="${vals.taux}"><div class="error"></div></div></div>
        <div class="field"><label>Montant en FCFA</label><input type="text" id="f-fcfa-display" readonly value="${formatFCFANumber(computeFCFA(vals.montantUSD,vals.taux))}"></div>
        ${editing?'':`<div class="field" data-field="montantPaye"><label for="f-paye">Montant payé <span class="optional-tag">(facultatif)</span></label><input type="number" id="f-paye" min="0" step="0.01" placeholder="0" value="${vals.montantPaye}"><div class="hint">Laissez vide si aucun paiement n’est effectué au moment de la transaction.</div><div class="error"></div></div>`}
        <div class="form-actions"><button type="submit" class="btn btn-primary" ${state.clients.length===0?'disabled':''}>${editing?'Enregistrer les modifications':'Ajouter la transaction'}</button>${editing?'':'<button type="button" class="btn btn-ghost" data-action="clear-form">Vider</button>'}</div>
      </form></div><div><div class="receipt" id="receiptPreview"></div></div></div>`;
    renderReceiptPreview();
  }

  function currentFormValues(){
    const d=document.getElementById('f-date'); if(!d)return null;
    const clientId=document.getElementById('f-client').value;
    return {date:d.value,clientId,nom:getClient(clientId)?.nom||'',montantUSD:document.getElementById('f-usd').value,taux:document.getElementById('f-taux').value,montantPaye:document.getElementById('f-paye')?.value||''};
  }
  function updateLiveComputedFields(){const v=currentFormValues();if(!v)return;const f=computeFCFA(v.montantUSD,v.taux);document.getElementById('f-fcfa-display').value=formatFCFANumber(f);renderReceiptPreview();}
  function renderReceiptPreview(){
    const box=document.getElementById('receiptPreview');if(!box)return;const v=currentFormValues();if(!v)return;const f=computeFCFA(v.montantUSD,v.taux),paye=Math.max(0,toNumber(v.montantPaye)),restant=round2(f-paye);
    const paymentSummary=state.editingId?'':`<div class="receipt-row"><span class="k">Montant payé</span><span class="v">${formatFCFA(paye)}</span></div><div class="receipt-row"><span class="k">Reste après paiement</span><span class="v">${formatFCFA(restant)}</span></div>`;
    box.innerHTML=`<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:4px;"><div class="receipt-eyebrow">Aperçu de la transaction</div><button type="button" class="btn btn-ghost btn-sm receipt-print-btn" data-action="print-receipt">Imprimer</button></div><div class="receipt-brand">${esc(appSiteName())}</div><div class="receipt-date">${v.date?formatDateFR(v.date):'—'}</div><div class="receipt-perf"></div><div class="receipt-row"><span class="k">Client</span><span class="v">${esc(v.nom||'—')}</span></div><div class="receipt-row"><span class="k">Montant envoyé</span><span class="v">${toNumber(v.montantUSD).toLocaleString('en-US', {minimumFractionDigits:2, maximumFractionDigits:2})}</span></div><div class="receipt-row"><span class="k">Taux appliqué</span><span class="v">${formatTaux(v.taux)}</span></div><div class="receipt-perf"></div><div class="receipt-hero"><div class="k">Montant de la transaction</div><div class="v">${formatFCFANumber(f)}</div></div>${paymentSummary}`;
  }

  function printReceiptPreview(){
    const source=document.getElementById('receiptPreview');
    if(!source)return;
    const clone=source.cloneNode(true);
    clone.querySelectorAll('.receipt-print-btn').forEach(el=>el.remove());
    const w=window.open('','_blank','width=760,height=900');
    if(!w){showToast("Le navigateur a bloqué la fenêtre d'impression. Autorisez les fenêtres contextuelles puis réessayez.",'error');return;}
    w.document.write(`<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8"><title>Transaction - ${esc(appSiteName())}</title><style>
      @page{size:A4 portrait;margin:18mm;}
      *{box-sizing:border-box;} body{margin:0;background:#fff;color:#1B1B17;font-family:Arial,sans-serif;}
      .receipt{width:100%;max-width:620px;margin:0 auto;border:1px solid #DCD4BE;border-radius:12px;padding:28px;font-family:Consolas,monospace;}
      .receipt-eyebrow{font-family:Arial,sans-serif;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#6F6957;font-weight:700;}
      .receipt-brand{font-family:Arial,sans-serif;font-weight:700;font-size:19px;color:#15243F;margin-top:6px;}
      .receipt-date{font-size:12px;color:#6F6957;margin-top:7px;}
      .receipt-perf{border-top:2px dashed #DCD4BE;margin:20px 0;height:0;}
      .receipt-row{display:flex;justify-content:space-between;gap:24px;align-items:baseline;font-size:14px;margin-bottom:10px;}
      .receipt-row .k{font-family:Arial,sans-serif;color:#6F6957;} .receipt-row .v{font-weight:700;text-align:right;}
      .receipt-hero{text-align:center;margin:22px 0 16px;} .receipt-hero .k{font-family:Arial,sans-serif;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#6F6957;font-weight:700;}
      .receipt-hero .v{font-size:32px;font-weight:700;color:#C08A2A;margin-top:7px;}
    </style></head><body>${clone.outerHTML}</body></html>`);
    w.document.close();
    try{w.opener=null;}catch(err){}
    setTimeout(()=>{try{w.focus();w.print();}catch(err){}},250);
  }

  function renderList(){
    const el=document.getElementById('view-list');let list=sortedTransactions(state.transactions);
    if(state.listSearch.trim()){const q=state.listSearch.toLowerCase();list=list.filter(t=>clientName(t).toLowerCase().includes(q));}
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Liste des transactions</h2><div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="print-view" data-view="list">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="list">PDF</button></div></div><div class="filters"><input type="text" id="searchInput" placeholder="Rechercher un client..." value="${esc(state.listSearch)}"></div>${list.length?renderTableRows(list):emptyState('Aucun résultat','Modifiez la recherche ou ajoutez une transaction.')}</div>`;wrapTableInScroll(el);
  }

  function renderClients(){
    const el=document.getElementById('view-clients');
    let clients=aggregateByClient().sort((a,b)=>a.nom.localeCompare(b.nom));
    if(state.clientFilter.trim()){
      const q=state.clientFilter.toLowerCase();
      clients=clients.filter(g=>g.nom.toLowerCase().includes(q)||(g.client.telephone||'').includes(q));
    }
    const pageMeta=paginationMeta(clients.length,state.clientDirectoryPage,5);
    state.clientDirectoryPage=pageMeta.page;
    const pageClients=clients.slice(pageMeta.start,pageMeta.end);
    const rows=pageClients.map(g=>`<tr><td class="client-cell">${esc(g.nom)}</td><td>${esc(g.client.telephone||'—')}</td><td>${esc(g.client.adresse||'—')}</td><td class="mono num">${formatFCFA(g.totalFCFA)}</td><td class="mono num">${formatFCFA(g.totalPaye)}</td><td class="mono num">${accountBalanceHTML(g.totalRestant)}</td><td><div class="row-actions"><button class="btn btn-gold btn-sm" data-action="pay-client" data-key="${g.id}">Ajouter paiement</button><button class="btn btn-ghost btn-sm" data-action="view-client" data-key="${g.id}">Détails</button><button class="icon-btn" data-action="edit-client" data-key="${g.id}" title="Modifier le client">${iconEdit()}</button></div></td></tr>`).join('');
    const table=clients.length?`<table><thead><tr><th>Client</th><th>Téléphone</th><th>Adresse</th><th class="num">Total dû</th><th class="num">Payé</th><th class="num">Restant</th><th></th></tr></thead><tbody>${rows}</tbody></table>${renderPagination(clients.length,state.clientDirectoryPage,5,'client-directory-page')}`:emptyState('Aucun client','Ajoutez votre premier client pour commencer.');
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Répertoire clients</h2><div class="row-actions"><button class="btn btn-ghost" data-action="print-view" data-view="clients">Imprimer</button><button class="btn btn-primary" data-action="pdf-view" data-view="clients">PDF</button><button class="btn btn-ghost" data-action="bulk-clients">Clients multiples</button><button class="btn btn-ghost" data-action="bulk-client-transactions">Transactions multiples</button><button class="btn btn-gold" data-action="new-client">${iconPlusSmall()} Nouveau client</button></div></div><div class="filters"><input type="text" id="clientListFilter" placeholder="Rechercher par nom ou téléphone..." value="${esc(state.clientFilter)}"></div>${table}</div>`;
    wrapTableInScroll(el);
  }

  function renderPayments(){
    const el=document.getElementById('view-payments');let pays=allPayments();
    if(state.paymentSearch.trim()){const q=state.paymentSearch.toLowerCase();pays=pays.filter(p=>p.clientNom.toLowerCase().includes(q));}
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Journal des paiements et retraits</h2><div class="row-actions"><button class="btn btn-ghost" data-action="print-view" data-view="payments">Imprimer</button><button class="btn btn-primary" data-action="pdf-view" data-view="payments">PDF</button><button class="btn btn-gold" data-action="new-payment">${iconPlusSmall()} Ajouter un paiement</button></div></div><div class="banner">Les montants positifs sont des paiements. Les montants négatifs sont automatiquement enregistrés comme retraits. Ces mouvements ne sont liés à aucune transaction.</div><div class="filters"><input type="text" id="paymentSearch" placeholder="Rechercher un client..." value="${esc(state.paymentSearch)}"></div>${pays.length?renderPaymentTable(pays):emptyState('Aucun mouvement enregistré','Ajoutez un paiement ou un retrait au compte d’un client pour commencer.')}</div>`;wrapTableInScroll(el);
  }

  function renderUnpaidRows(groups){
    const rows=groups.sort((a,b)=>b.totalRestant-a.totalRestant).map(g=>`<tr><td class="client-cell">${esc(g.nom)}</td><td class="mono num">${g.transactions.length}</td><td class="mono num">${formatFCFA(g.totalFCFA)}</td><td class="mono num">${formatFCFA(g.totalPaye)}</td><td class="mono num" style="color:var(--red);font-weight:600;">${formatFCFA(g.totalRestant)}</td><td><div class="row-actions"><button class="btn btn-gold btn-sm" data-action="pay-client" data-key="${g.id}">Paiement</button><button class="btn btn-ghost btn-sm" data-action="view-client" data-key="${g.id}">Détail</button></div></td></tr>`).join('');
    return `<table><thead><tr><th>Client</th><th class="num">Transactions</th><th class="num">Total dû</th><th class="num">Total payé</th><th class="num">Restant</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  }
  function renderUnpaid(){
    const el=document.getElementById('view-unpaid');
    const allGroups=aggregateByClient().filter(g=>g.totalRestant>0.009);
    let groups=[...allGroups];
    if(state.unpaidSearch.trim()){
      const q=state.unpaidSearch.toLowerCase();
      groups=groups.filter(g=>g.nom.toLowerCase().includes(q)||(g.client?.telephone||'').toLowerCase().includes(q));
    }
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>${allGroups.length} client${allGroups.length>1?'s':''} non réglé${allGroups.length>1?'s':''}</h2><div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="print-view" data-view="unpaid">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="unpaid">PDF</button></div></div><div class="filters"><input type="text" id="unpaidSearch" placeholder="Rechercher un client par nom ou téléphone..." value="${esc(state.unpaidSearch)}"></div>${groups.length?renderUnpaidRows(groups):emptyState(state.unpaidSearch?'Aucun résultat':'Aucun client en attente',state.unpaidSearch?'Aucun client non réglé ne correspond à votre recherche.':'Tous les comptes clients sont à jour.')}</div>`;
    wrapTableInScroll(el);
  }


  function renderClientCancelled(){
    const el=document.getElementById('view-client-cancelled');if(!el)return;
    const totalCancelled=state.transactions.filter(t=>t.annulee).length;
    let rows=state.transactions.filter(t=>t.annulee).sort((a,b)=>{
      const da=a.dateAnnulation||a.date||'',db=b.dateAnnulation||b.date||'';
      if(da!==db)return da<db?1:-1;
      return (b.date||'').localeCompare(a.date||'');
    });
    if(state.clientCancelledSearch.trim()){
      const q=state.clientCancelledSearch.toLowerCase();
      rows=rows.filter(t=>{const c=getClient(t.clientId);const usdRaw=String(toNumber(t.montantUSD)).toLowerCase();const usdFmt=toNumber(t.montantUSD).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2}).toLowerCase();return clientName(t).toLowerCase().includes(q)||(c?.telephone||'').toLowerCase().includes(q)||usdRaw.includes(q)||usdFmt.includes(q);});
    }
    const body=rows.map(t=>{const c=getClient(t.clientId),fcfa=computeFCFA(t.montantUSD,t.taux);return `<tr class="transaction-cancelled">
      <td class="mono">${formatDateFR(t.date)}</td><td class="client-cell">${esc(clientName(t))}</td><td>${esc(c?.telephone||'—')}</td>
      <td class="mono num">${formatUSD(t.montantUSD)}</td><td class="mono num">${formatTaux(t.taux)}</td><td class="mono num">${formatFCFANumber(fcfa)}</td>
      <td class="cancel-date">${formatDateFR(t.dateAnnulation)}</td><td><div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="view-client" data-key="${esc(t.clientId)}">Détails</button><button class="btn btn-primary btn-sm" data-action="toggle-transaction-cancel" data-id="${esc(t.id)}">Réactiver</button></div></td>
    </tr>`;}).join('');
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Swifts clients annulés (${totalCancelled})</h2></div>
      <div class="filters"><input type="text" id="clientCancelledSearch" placeholder="Rechercher par nom, téléphone ou montant USD..." value="${esc(state.clientCancelledSearch)}"></div>
      ${rows.length?`<table><thead><tr><th>Date transaction</th><th>Client</th><th>Téléphone</th><th class="num">USD</th><th class="num">Taux</th><th class="num">Transaction FCFA</th><th>Annulée le</th><th></th></tr></thead><tbody>${body}</tbody></table>`:emptyState(state.clientCancelledSearch?'Aucun résultat':'Aucun swift annulé',state.clientCancelledSearch?'Aucune transaction annulée ne correspond à votre recherche.':'Aucune transaction client annulée pour le moment.')}</div>`;
    wrapTableInScroll(el);
  }

  function printCurrentView(viewName){
    const selectedGroup=state.selectedClient?aggregateByClient().find(g=>g.id===state.selectedClient):null;
    const selectedSupplierGroup=state.selectedSupplier?aggregateBySupplier().find(g=>g.id===state.selectedSupplier):null;
    const config={
      list:{id:'view-list',title:'Liste des transactions'},
      clients:{id:'view-clients',title:'Liste des clients'},
      payments:{id:'view-payments',title:'Journal des paiements et retraits'},
      unpaid:{id:'view-unpaid',title:'Clients non réglés'},
      byclient:{id:'view-clients',selector:'.client-history-panel table',title:selectedGroup?'Historique du compte - '+selectedGroup.nom:'Historique par client'},
      suppliers:{id:'view-suppliers',title:'Liste des fournisseurs'},
      'supplier-unpaid':{id:'view-supplier-unpaid',title:'Fournisseurs non réglés'},
      bysupplier:{id:'view-suppliers',selector:'.supplier-history-panel table',title:selectedSupplierGroup?'Historique fournisseur - '+selectedSupplierGroup.nom:'Historique par fournisseur'},
      'swift-ibrahim':{id:'view-swift-ibrahim',title:currentSwiftAccount()?.name||'Swift'},
      bank:{id:'view-bank',title:currentBankAccount()?.name||'Banque'},
      tt:{id:'view-tt',title:currentTTAccount()?.name||'Compte TT'}
    }[viewName];
    if(!config)return;
    if(viewName==='byclient'&&!state.selectedClient){showToast('Sélectionnez un client avant d’imprimer.','error');return;}
    if(viewName==='bysupplier'&&!state.selectedSupplier){showToast('Sélectionnez un fournisseur avant d’imprimer.','error');return;}
    const section=document.getElementById(config.id);
    const table=section?.querySelector(config.selector||'table');
    if(!table){showToast("Aucune donnée à imprimer.",'error');return;}

    const clone=table.cloneNode(true);
    clone.querySelectorAll('tr').forEach(row=>{
      if(row.lastElementChild)row.lastElementChild.remove();
    });

    const printWindow=window.open('','_blank','width=1100,height=800');
    if(!printWindow){showToast("La fenêtre d’impression a été bloquée par le navigateur.",'error');return;}
    const printedAt=new Date().toLocaleString('fr-FR');
    printWindow.document.write(`<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8"><title>${esc(config.title)}</title><style>
      @page{size:A4 landscape;margin:12mm;}
      *{box-sizing:border-box;}
      body{font-family:Arial,sans-serif;color:#1B1B17;margin:0;padding:0;font-size:11px;}
      h1{font-size:20px;margin:0 0 4px;}
      .meta{color:#666;margin-bottom:18px;font-size:10px;}
      table{width:100%;border-collapse:collapse;}
      th,td{border:1px solid #cfcfcf;padding:7px 8px;text-align:left;vertical-align:middle;}
      th{background:#f0f0f0;text-transform:uppercase;font-size:9px;letter-spacing:.03em;}
      .num{text-align:right;}
      .mono{font-family:"Courier New",monospace;}
      .badge{border:1px solid #aaa;border-radius:999px;padding:2px 7px;white-space:nowrap;}
      button,svg{display:none!important;}
    </style></head><body><h1>${esc(appSiteName())}</h1><div class="meta">${esc(config.title)} · Imprimé le ${esc(printedAt)}</div>${clone.outerHTML}</body></html>`);
    printWindow.document.close();
    try{printWindow.opener=null;}catch(err){}
    printWindow.focus();
    setTimeout(()=>{printWindow.print();},250);
  }


  function pdfViewConfig(viewName){
    const selectedGroup=state.selectedClient?aggregateByClient().find(g=>g.id===state.selectedClient):null;
    const selectedSupplierGroup=state.selectedSupplier?aggregateBySupplier().find(g=>g.id===state.selectedSupplier):null;
    return {
      list:{id:'view-list',title:'Liste des transactions',filename:'transactions'},
      clients:{id:'view-clients',title:'Liste des clients',filename:'clients'},
      payments:{id:'view-payments',title:'Journal des paiements et retraits',filename:'paiements-retraits'},
      unpaid:{id:'view-unpaid',title:'Clients non réglés',filename:'clients-non-regles'},
      byclient:{id:'view-clients',selector:'.client-history-panel table',title:selectedGroup?'Historique du compte - '+selectedGroup.nom:'Historique par client',filename:selectedGroup?'historique-'+selectedGroup.nom:'historique-client'},
      suppliers:{id:'view-suppliers',title:'Liste des fournisseurs',filename:'fournisseurs'},
      'supplier-unpaid':{id:'view-supplier-unpaid',title:'Fournisseurs non réglés',filename:'fournisseurs-non-regles'},
      bysupplier:{id:'view-suppliers',selector:'.supplier-history-panel table',title:selectedSupplierGroup?'Historique fournisseur - '+selectedSupplierGroup.nom:'Historique par fournisseur',filename:selectedSupplierGroup?'historique-fournisseur-'+selectedSupplierGroup.nom:'historique-fournisseur'},
      'swift-ibrahim':{id:'view-swift-ibrahim',title:currentSwiftAccount()?.name||'Swift',filename:(currentSwiftAccount()?.name||'swift').toLowerCase().replace(/[^a-z0-9]+/gi,'-')},
      bank:{id:'view-bank',title:currentBankAccount()?.name||'Banque',filename:(currentBankAccount()?.name||'banque').toLowerCase().replace(/[^a-z0-9]+/gi,'-')},
      tt:{id:'view-tt',title:currentTTAccount()?.name||'Compte TT',filename:(currentTTAccount()?.name||'compte-tt').toLowerCase().replace(/[^a-z0-9]+/gi,'-')}
    }[viewName];
  }

  function pdfLatin1Bytes(str){
    const normalized=String(str).replace(/[–—]/g,'-').replace(/[’‘]/g,"'").replace(/…/g,'...').replace(/œ/g,'oe').replace(/Œ/g,'OE');
    const bytes=new Uint8Array(normalized.length);
    for(let i=0;i<normalized.length;i++) bytes[i]=normalized.charCodeAt(i)&255;
    return bytes;
  }

  function pdfSafeText(value){
    return String(value??'').replace(/\s+/g,' ').trim().replace(/[–—]/g,'-').replace(/[’‘]/g,"'").replace(/…/g,'...').replace(/œ/g,'oe').replace(/Œ/g,'OE');
  }

  function pdfEscape(value){
    return pdfSafeText(value).replace(/\\/g,'\\\\').replace(/\(/g,'\\(').replace(/\)/g,'\\)');
  }

  function pdfWrapText(value,maxChars){
    const text=pdfSafeText(value);
    if(!text)return [''];
    const words=text.split(' '),lines=[];
    let line='';
    words.forEach(word=>{
      if(word.length>maxChars){
        if(line){lines.push(line);line='';}
        for(let i=0;i<word.length;i+=maxChars) lines.push(word.slice(i,i+maxChars));
        return;
      }
      const candidate=line?line+' '+word:word;
      if(candidate.length<=maxChars) line=candidate;
      else{if(line)lines.push(line);line=word;}
    });
    if(line)lines.push(line);
    return lines.length?lines:[''];
  }

  function buildSimpleTablePdf(title,headers,rows){
    const pageW=842,pageH=595,margin=28,contentW=pageW-margin*2;
    const fontSize=7.2,lineH=9.2,headerH=22,topY=516,bottomY=30;
    const sampleRows=rows.slice(0,80);
    const weights=headers.map((h,i)=>{
      let m=Math.max(7,pdfSafeText(h).length);
      sampleRows.forEach(r=>{m=Math.max(m,Math.min(36,pdfSafeText(r[i]??'').length));});
      return Math.min(28,Math.max(8,m));
    });
    const weightSum=weights.reduce((a,b)=>a+b,0);
    const widths=weights.map(w=>contentW*w/weightSum);
    const maxChars=widths.map(w=>Math.max(5,Math.floor((w-6)/(fontSize*.52))));

    const prepared=rows.map(row=>{
      const cells=headers.map((_,i)=>pdfWrapText(row[i]??'',maxChars[i]));
      const lines=Math.max(1,...cells.map(c=>c.length));
      return {cells,height:Math.max(18,lines*lineH+7)};
    });

    const pages=[];
    let current=[],used=0;
    const maxBody=topY-bottomY-headerH;
    prepared.forEach(row=>{
      if(current.length && used+row.height>maxBody){pages.push(current);current=[];used=0;}
      current.push(row);used+=row.height;
    });
    if(current.length||!pages.length)pages.push(current);

    function textCmd(x,y,txt,size=fontSize,bold=false){return `BT /F${bold?2:1} ${size.toFixed(1)} Tf ${x.toFixed(1)} ${y.toFixed(1)} Td (${pdfEscape(txt)}) Tj ET`;}
    const streams=pages.map((pageRows,pageIndex)=>{
      const c=[];
      c.push('0.35 w');
      c.push(textCmd(margin,pageH-31,appSiteName(),16,true));
      c.push(textCmd(margin,pageH-48,title,11,true));
      c.push(textCmd(pageW-145,pageH-46,`Page ${pageIndex+1}/${pages.length}`,8,false));
      c.push(textCmd(margin,pageH-62,'Généré le '+new Date().toLocaleString('fr-FR'),7.5,false));
      let y=topY;
      let x=margin;
      headers.forEach((h,i)=>{
        c.push(`${x.toFixed(1)} ${(y-headerH).toFixed(1)} ${widths[i].toFixed(1)} ${headerH.toFixed(1)} re S`);
        const hs=pdfWrapText(h,maxChars[i]).slice(0,2);
        hs.forEach((line,li)=>c.push(textCmd(x+3,y-10-li*8,line,6.8,true)));
        x+=widths[i];
      });
      y-=headerH;
      pageRows.forEach(row=>{
        x=margin;
        row.cells.forEach((lines,i)=>{
          c.push(`${x.toFixed(1)} ${(y-row.height).toFixed(1)} ${widths[i].toFixed(1)} ${row.height.toFixed(1)} re S`);
          lines.forEach((line,li)=>c.push(textCmd(x+3,y-10-li*lineH,line)));
          x+=widths[i];
        });
        y-=row.height;
      });
      return c.join('\n');
    });

    const pageCount=streams.length;
    const kids=[];
    for(let i=0;i<pageCount;i++)kids.push(`${5+i*2} 0 R`);
    const objects=[];
    objects[1]='<< /Type /Catalog /Pages 2 0 R >>';
    objects[2]=`<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pageCount} >>`;
    objects[3]='<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';
    objects[4]='<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>';
    streams.forEach((stream,i)=>{
      const pageObj=5+i*2,contentObj=pageObj+1;
      objects[pageObj]=`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageW} ${pageH}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentObj} 0 R >>`;
      objects[contentObj]=`<< /Length ${pdfLatin1Bytes(stream).length} >>\nstream\n${stream}\nendstream`;
    });

    const header='%PDF-1.4\n%âãÏÓ\n';
    const parts=[header],offsets=[0];
    let offset=pdfLatin1Bytes(header).length;
    for(let i=1;i<objects.length;i++){
      offsets[i]=offset;
      const obj=`${i} 0 obj\n${objects[i]}\nendobj\n`;
      parts.push(obj);offset+=pdfLatin1Bytes(obj).length;
    }
    const xrefOffset=offset;
    let xref=`xref\n0 ${objects.length}\n0000000000 65535 f \n`;
    for(let i=1;i<objects.length;i++)xref+=String(offsets[i]).padStart(10,'0')+' 00000 n \n';
    const trailer=`trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
    parts.push(xref,trailer);
    const arrays=parts.map(pdfLatin1Bytes);
    const total=arrays.reduce((s,a)=>s+a.length,0),out=new Uint8Array(total);
    let pos=0;arrays.forEach(a=>{out.set(a,pos);pos+=a.length;});
    return out;
  }

  function downloadCurrentViewPdf(viewName){
    const config=pdfViewConfig(viewName);
    if(!config)return;
    if(viewName==='byclient'&&!state.selectedClient){showToast('Sélectionnez un client avant de générer le PDF.','error');return;}
    if(viewName==='bysupplier'&&!state.selectedSupplier){showToast('Sélectionnez un fournisseur avant de générer le PDF.','error');return;}
    const section=document.getElementById(config.id);
    const table=section?.querySelector(config.selector||'table');
    if(!table){showToast('Aucune donnée à exporter en PDF.','error');return;}
    const headerCells=[...table.querySelectorAll('thead th')];
    let keepCount=headerCells.length;
    if(keepCount&&pdfSafeText(headerCells[keepCount-1].innerText)==='')keepCount--;
    const headers=headerCells.slice(0,keepCount).map(th=>pdfSafeText(th.innerText));
    const rows=[...table.querySelectorAll('tbody tr')].map(tr=>[...tr.children].slice(0,keepCount).map(td=>pdfSafeText(td.innerText)));
    if(!rows.length){showToast('Aucune donnée à exporter en PDF.','error');return;}
    const pdf=buildSimpleTablePdf(config.title,headers,rows);
    const blob=new Blob([pdf],{type:'application/pdf'});
    const url=URL.createObjectURL(blob),a=document.createElement('a');
    const safeName=config.filename.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
    a.href=url;a.download=(safeName||'badenya-transfert')+'.pdf';document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
    showToast('PDF généré avec succès.');
  }

  function clientLedger(clientId){
    const entries=[];

    state.transactions.filter(t=>t.clientId===clientId).forEach(t=>{
      entries.push({
        kind:'transaction', id:t.id, date:t.date,
        createdAt:t.createdAt||'', montantUSD:toNumber(t.montantUSD),
        taux:toNumber(t.taux), montantFCFA:computeFCFA(t.montantUSD,t.taux),
        annulee:!!t.annulee, dateAnnulation:t.dateAnnulation||''
      });
    });

    state.payments.filter(p=>p.clientId===clientId).forEach(p=>{
      entries.push({
        kind:'payment', id:p.id, date:p.date,
        createdAt:p.createdAt||'', montant:toNumber(p.montant),
        type:toNumber(p.montant)<0?'retrait':'paiement',
        mode:p.mode||'', reference:p.reference||'', note:p.note||''
      });
    });

    entries.sort((a,b)=>{
      if(a.date!==b.date) return a.date<b.date?-1:1;
      const createdCompare=(a.createdAt||'').localeCompare(b.createdAt||'');
      if(createdCompare!==0) return createdCompare;
      if(a.kind!==b.kind) return a.kind==='transaction'?-1:1;
      return String(a.id).localeCompare(String(b.id));
    });

    let solde=0;
    return entries.map(entry=>{
      if(entry.kind==='transaction'){ if(!entry.annulee) solde=round2(solde+entry.montantFCFA); }
      else solde=round2(solde-entry.montant);
      return {...entry, restantApres:solde, soldeCompte:solde};
    });
  }

  function renderClientLedger(clientId,dateFrom='',dateTo='',sortOrder='asc',page=1){
    let entries=clientLedger(clientId);
    if(dateFrom) entries=entries.filter(e=>e.date>=dateFrom);
    if(dateTo) entries=entries.filter(e=>e.date<=dateTo);
    if(sortOrder==='desc') entries=[...entries].reverse();
    if(!entries.length) return emptyState('Aucun mouvement','Aucun mouvement ne correspond à la période sélectionnée.');

    const pageMeta=paginationMeta(entries.length,page,15);
    state.clientHistoryPage=pageMeta.page;
    const pageEntries=entries.slice(pageMeta.start,pageMeta.end);
    const rows=pageEntries.map(e=>{
      if(e.kind==='transaction'){
        return `<tr class="${e.annulee?'transaction-cancelled':''}">
          <td class="mono">${formatDateFR(e.date)}</td>
          <td><span class="badge ${e.annulee?'badge-non_regle':'badge-partiel'}">${e.annulee?'Transaction annulée':'Transaction'}</span></td>
          <td class="mono num">${formatUSD(e.montantUSD)}</td>
          <td class="mono num">${formatTaux(e.taux)}</td>
          <td class="mono num" style="font-weight:600;">${formatFCFANumber(e.montantFCFA)}</td>
          <td class="mono num">—</td>
          <td class="mono num">${accountBalanceHTML(e.soldeCompte)}</td>
          <td class="cancel-date">${e.annulee?formatDateFR(e.dateAnnulation):'—'}</td>
          <td><div class="row-actions">
            <button class="icon-btn ${e.annulee?'restore-tx':'cancel-tx'}" data-action="toggle-transaction-cancel" data-id="${e.id}" title="${e.annulee?'Réactiver la transaction':'Annuler la transaction'}">${e.annulee?'↺':'✕'}</button>
            <button class="icon-btn" data-action="edit" data-id="${e.id}" title="Modifier la transaction">${iconEdit()}</button>
          </div></td>
        </tr>`;
      }

      const isRetrait=toNumber(e.montant)<0;
      return `<tr>
        <td class="mono">${formatDateFR(e.date)}</td>
        <td><span class="badge ${isRetrait?'badge-non_regle':'badge-regle'}">${isRetrait?'Retrait':'Paiement'}</span></td>
        <td class="mono num">—</td>
        <td class="mono num">—</td>
        <td class="mono num">—</td>
        <td class="mono num" style="font-weight:600;${isRetrait?'color:var(--red);':'color:var(--green);'}">${formatFCFA(e.montant)}</td>
        <td class="mono num">${accountBalanceHTML(e.soldeCompte)}</td>
        <td class="mono">—</td>
        <td><div class="row-actions">
          <button class="icon-btn" data-action="edit-payment" data-payment-id="${e.id}" title="Modifier ce mouvement">${iconEdit()}</button>
          <button class="icon-btn del" data-action="delete-payment" data-payment-id="${e.id}" title="Supprimer ce mouvement">${iconTrash()}</button>
        </div></td>
      </tr>`;
    }).join('');

    return `<table><thead><tr>
      <th><span class="date-sort-head">Date <span class="date-sort-controls"><button type="button" class="date-sort-btn ${sortOrder==='asc'?'active':''}" data-action="sort-byclient-date" data-order="asc" title="Ordre croissant (plus ancien au plus récent)">↑</button><button type="button" class="date-sort-btn ${sortOrder==='desc'?'active':''}" data-action="sort-byclient-date" data-order="desc" title="Ordre décroissant (plus récent au plus ancien)">↓</button></span></span></th><th>Type</th><th class="num">USD</th><th class="num">Taux</th>
      <th class="num">Transaction FCFA</th><th class="num">Paiement</th>
      <th class="num">Solde restant</th><th>Annulée le</th><th></th>
    </tr></thead><tbody>${rows}</tbody></table>${renderPagination(entries.length,state.clientHistoryPage,15,'client-history-page')}`;
  }

  function renderByClient(){
    const el=document.getElementById('view-clients');
    const clients=aggregateByClient().sort((a,b)=>a.nom.localeCompare(b.nom));
    if(!clients.length){
      return;
    }

    const clientQuery=state.byClientClientSearch.trim().toLowerCase();
    const filteredClients=clientQuery?clients.filter(c=>
      c.nom.toLowerCase().includes(clientQuery) ||
      String(c.client?.telephone||'').toLowerCase().includes(clientQuery)
    ):clients;
    const chips=filteredClients.map(c=>`<button class="client-chip ${state.selectedClient===c.id?'active':''}" data-action="select-client" data-key="${c.id}">${esc(c.nom)} <span class="n">(${c.transactions.length})</span></button>`).join('');
    const selected=state.selectedClient?clients.find(c=>c.id===state.selectedClient):null;
    let detail='';

    if(selected){
      detail=`<div class="summary-row">
        <div class="stat-card"><div class="stat-label">Transactions</div><div class="stat-value">${selected.transactions.length}</div></div>
        <div class="stat-card"><div class="stat-label">Total envoyé</div><div class="stat-value">${formatUSD(selected.totalUSD)}</div></div>
        <div class="stat-card"><div class="stat-label">Total dû</div><div class="stat-value gold">${formatFCFA(selected.totalFCFA)}</div></div>
        <div class="stat-card"><div class="stat-label">${selected.totalRestant<-0.009?'On doit au client':selected.totalRestant>0.009?'Reste à payer':'Solde'}</div><div class="stat-value ${selected.totalRestant>0.009?'red':selected.totalRestant<-0.009?'gold':''}">${formatFCFA(Math.abs(selected.totalRestant))}</div></div>
      </div>
      <div class="panel client-history-panel">
        <div class="panel-head">
          <div><h2>Historique du compte ${esc(selected.nom)}</h2><p style="color:var(--ink-muted);font-size:12.5px;margin-top:4px;">Transactions et paiements réunis dans l’ordre chronologique.</p></div>
          <div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="print-view" data-view="byclient">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="byclient">PDF</button><button class="btn btn-ghost btn-sm" data-action="bulk-client-transactions" data-key="${selected.id}">Transactions multiples</button><button class="btn btn-gold btn-sm" data-action="pay-client" data-key="${selected.id}">Ajouter un paiement</button></div>
        </div>
        <div class="filters" style="align-items:end;">
          <div><label for="byClientDateFrom" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Du</label><input type="date" id="byClientDateFrom" value="${esc(state.byClientDateFrom)}"></div>
          <div><label for="byClientDateTo" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Au</label><input type="date" id="byClientDateTo" value="${esc(state.byClientDateTo)}"></div>
          <button class="btn btn-ghost btn-sm" data-action="clear-byclient-dates">Réinitialiser les dates</button>
        </div>
        ${renderClientLedger(selected.id,state.byClientDateFrom,state.byClientDateTo,state.byClientSortOrder,state.clientHistoryPage)}
      </div>`;
    }else{
      detail=`<div class="panel">${emptyState('Sélectionnez un client','Choisissez un client pour consulter son compte complet.')}</div>`;
    }

    el.insertAdjacentHTML('beforeend', `<div class="panel">
      <div class="panel-head"><h2>Compte et historique client</h2></div>
      <p style="color:var(--ink-muted);font-size:13px;">Utilisez le bouton Détails dans le répertoire pour consulter le compte d’un client.</p>
    </div>${detail}`);
    wrapTableInScroll(el);
  }

  function renderSuppliers(){
    const el=document.getElementById('view-suppliers');
    let suppliers=aggregateBySupplier().sort((a,b)=>a.nom.localeCompare(b.nom));
    if(state.supplierFilter.trim()){
      const q=state.supplierFilter.toLowerCase();
      suppliers=suppliers.filter(g=>g.nom.toLowerCase().includes(q)||(g.supplier.telephone||'').includes(q));
    }
    const pageMeta=paginationMeta(suppliers.length,state.supplierDirectoryPage,5);
    state.supplierDirectoryPage=pageMeta.page;
    const pageSuppliers=suppliers.slice(pageMeta.start,pageMeta.end);
    const rows=pageSuppliers.map(g=>`<tr>
      <td class="client-cell">${esc(g.nom)}</td><td>${esc(g.supplier.telephone||'—')}</td><td>${esc(g.supplier.adresse||'—')}</td>
      <td class="mono num">${formatFCFA(g.totalFCFA)}</td><td class="mono num">${formatFCFA(g.totalPaye)}</td><td class="mono num">${supplierAccountBalanceHTML(g.totalRestant)}</td>
      <td><div class="row-actions">
        <button class="btn btn-gold btn-sm" data-action="supplier-transaction" data-key="${g.id}">Transaction</button>
        <button class="btn btn-primary btn-sm" data-action="pay-supplier" data-key="${g.id}">Paiement</button>
        <button class="btn btn-ghost btn-sm" data-action="view-supplier" data-key="${g.id}">Détails</button>
        <button class="icon-btn" data-action="edit-supplier" data-key="${g.id}" title="Modifier le fournisseur">${iconEdit()}</button>
      </div></td></tr>`).join('');
    const table=suppliers.length?`<table><thead><tr><th>Fournisseur</th><th>Téléphone</th><th>Adresse</th><th class="num">Total dû</th><th class="num">Payé</th><th class="num">Restant</th><th></th></tr></thead><tbody>${rows}</tbody></table>${renderPagination(suppliers.length,state.supplierDirectoryPage,5,'supplier-directory-page')}`:emptyState('Aucun fournisseur','Ajoutez votre premier fournisseur pour commencer.');
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Répertoire fournisseurs</h2><div class="row-actions">
      <button class="btn btn-ghost" data-action="print-view" data-view="suppliers">Imprimer</button>
      <button class="btn btn-primary" data-action="pdf-view" data-view="suppliers">PDF</button>
      <button class="btn btn-ghost" data-action="bulk-suppliers">Fournisseurs multiples</button>
      <button class="btn btn-ghost" data-action="bulk-supplier-transactions">Transactions multiples</button>
      <button class="btn btn-gold" data-action="new-supplier">${iconPlusSmall()} Nouveau fournisseur</button>
    </div></div><div class="filters"><input type="text" id="supplierListFilter" placeholder="Rechercher par nom ou téléphone..." value="${esc(state.supplierFilter)}"></div>${table}</div>`;
    wrapTableInScroll(el);
  }

  function renderSupplierUnpaidRows(groups){
    const rows=[...groups].sort((a,b)=>b.totalRestant-a.totalRestant).map(g=>`<tr>
      <td class="client-cell">${esc(g.nom)}</td><td class="mono num">${g.transactions.length}</td>
      <td class="mono num">${formatFCFA(g.totalFCFA)}</td><td class="mono num">${formatFCFA(g.totalPaye)}</td>
      <td class="mono num" style="color:var(--red);font-weight:600;">${formatFCFA(g.totalRestant)}</td>
      <td><div class="row-actions"><button class="btn btn-primary btn-sm" data-action="pay-supplier" data-key="${g.id}">Paiement</button><button class="btn btn-ghost btn-sm" data-action="view-supplier" data-key="${g.id}">Détail</button></div></td>
    </tr>`).join('');
    return `<table><thead><tr><th>Fournisseur</th><th class="num">Transactions</th><th class="num">Total dû</th><th class="num">Total payé</th><th class="num">Restant</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  function renderSupplierUnpaid(){
    const el=document.getElementById('view-supplier-unpaid');
    const allGroups=aggregateBySupplier().filter(g=>g.totalRestant>0.009);
    let groups=[...allGroups];
    if(state.supplierUnpaidSearch.trim()){
      const q=state.supplierUnpaidSearch.toLowerCase();
      groups=groups.filter(g=>g.nom.toLowerCase().includes(q)||(g.supplier?.telephone||'').toLowerCase().includes(q));
    }
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>${allGroups.length} fournisseur${allGroups.length>1?'s':''} non réglé${allGroups.length>1?'s':''}</h2><div class="row-actions">
      <button class="btn btn-ghost btn-sm" data-action="print-view" data-view="supplier-unpaid">Imprimer</button>
      <button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="supplier-unpaid">PDF</button>
    </div></div><div class="filters"><input type="text" id="supplierUnpaidSearch" placeholder="Rechercher un fournisseur par nom ou téléphone..." value="${esc(state.supplierUnpaidSearch)}"></div>${groups.length?renderSupplierUnpaidRows(groups):emptyState(state.supplierUnpaidSearch?'Aucun résultat':'Aucun fournisseur en attente',state.supplierUnpaidSearch?'Aucun fournisseur non réglé ne correspond à votre recherche.':'Tous les comptes fournisseurs sont à jour.')}</div>`;
    wrapTableInScroll(el);
  }


  function renderSupplierCancelled(){
    const el=document.getElementById('view-supplier-cancelled');if(!el)return;
    const totalCancelled=state.supplierTransactions.filter(t=>t.annulee).length;
    let rows=state.supplierTransactions.filter(t=>t.annulee).sort((a,b)=>{
      const da=a.dateAnnulation||a.date||'',db=b.dateAnnulation||b.date||'';
      if(da!==db)return da<db?1:-1;
      return (b.date||'').localeCompare(a.date||'');
    });
    if(state.supplierCancelledSearch.trim()){
      const q=state.supplierCancelledSearch.toLowerCase();
      rows=rows.filter(t=>{const f=getSupplier(t.supplierId);const usdRaw=String(toNumber(t.montantUSD)).toLowerCase();const usdFmt=toNumber(t.montantUSD).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2}).toLowerCase();return supplierName(t).toLowerCase().includes(q)||(f?.telephone||'').toLowerCase().includes(q)||usdRaw.includes(q)||usdFmt.includes(q);});
    }
    const body=rows.map(t=>{const f=getSupplier(t.supplierId),fcfa=computeFCFA(t.montantUSD,t.taux);return `<tr class="transaction-cancelled">
      <td class="mono">${formatDateFR(t.date)}</td><td class="client-cell">${esc(supplierName(t))}</td><td>${esc(f?.telephone||'—')}</td>
      <td class="mono num">${formatUSD(t.montantUSD)}</td><td class="mono num">${formatTaux(t.taux)}</td><td class="mono num">${formatFCFANumber(fcfa)}</td>
      <td class="cancel-date">${formatDateFR(t.dateAnnulation)}</td><td><div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="view-supplier" data-key="${esc(t.supplierId)}">Détails</button><button class="btn btn-primary btn-sm" data-action="toggle-supplier-transaction-cancel" data-id="${esc(t.id)}">Réactiver</button></div></td>
    </tr>`;}).join('');
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Swifts fournisseurs annulés (${totalCancelled})</h2></div>
      <div class="filters"><input type="text" id="supplierCancelledSearch" placeholder="Rechercher par nom, téléphone ou montant USD..." value="${esc(state.supplierCancelledSearch)}"></div>
      ${rows.length?`<table><thead><tr><th>Date transaction</th><th>Fournisseur</th><th>Téléphone</th><th class="num">USD</th><th class="num">Taux</th><th class="num">Transaction FCFA</th><th>Annulée le</th><th></th></tr></thead><tbody>${body}</tbody></table>`:emptyState(state.supplierCancelledSearch?'Aucun résultat':'Aucun swift annulé',state.supplierCancelledSearch?'Aucune transaction annulée ne correspond à votre recherche.':'Aucune transaction fournisseur annulée pour le moment.')}</div>`;
    wrapTableInScroll(el);
  }

  function renderSupplierLedger(supplierId,dateFrom='',dateTo='',sortOrder='asc',page=1){
    let entries=supplierLedger(supplierId);
    if(dateFrom) entries=entries.filter(e=>e.date>=dateFrom);
    if(dateTo) entries=entries.filter(e=>e.date<=dateTo);
    if(sortOrder==='desc') entries=[...entries].reverse();
    if(!entries.length) return emptyState('Aucun mouvement','Aucun mouvement ne correspond à la période sélectionnée.');
    const pageMeta=paginationMeta(entries.length,page,15);
    state.supplierHistoryPage=pageMeta.page;
    const pageEntries=entries.slice(pageMeta.start,pageMeta.end);
    const rows=pageEntries.map(e=>{
      if(e.kind==='transaction'){
        return `<tr class="${e.annulee?'transaction-cancelled':''}"><td class="mono">${formatDateFR(e.date)}</td><td><span class="badge ${e.annulee?'badge-non_regle':'badge-partiel'}">${e.annulee?'Transaction annulée':'Transaction'}</span></td>
          <td class="mono num">${formatUSD(e.montantUSD)}</td><td class="mono num">${formatTaux(e.taux)}</td><td class="mono num" style="font-weight:600;">${formatFCFANumber(e.montantFCFA)}</td><td class="mono num">—</td>
          <td class="mono num">${supplierAccountBalanceHTML(e.soldeCompte)}</td><td class="cancel-date">${e.annulee?formatDateFR(e.dateAnnulation):'—'}</td><td><div class="row-actions"><button class="icon-btn ${e.annulee?'restore-tx':'cancel-tx'}" data-action="toggle-supplier-transaction-cancel" data-id="${e.id}" title="${e.annulee?'Réactiver la transaction':'Annuler la transaction'}">${e.annulee?'↺':'✕'}</button><button class="icon-btn" data-action="edit-supplier-transaction" data-id="${e.id}" title="Modifier la transaction">${iconEdit()}</button></div></td></tr>`;
      }
      const isRetrait=toNumber(e.montant)<0;
      return `<tr><td class="mono">${formatDateFR(e.date)}</td><td><span class="badge ${isRetrait?'badge-non_regle':'badge-regle'}">${isRetrait?'Retrait':'Paiement'}</span></td>
        <td class="mono num">—</td><td class="mono num">—</td><td class="mono num">—</td><td class="mono num" style="font-weight:600;${isRetrait?'color:var(--red);':'color:var(--green);'}">${formatFCFA(e.montant)}</td>
        <td class="mono num">${supplierAccountBalanceHTML(e.soldeCompte)}</td><td class="mono">—</td><td><div class="row-actions"><button class="icon-btn" data-action="edit-supplier-payment" data-payment-id="${e.id}" title="Modifier ce mouvement">${iconEdit()}</button><button class="icon-btn del" data-action="delete-supplier-payment" data-payment-id="${e.id}" title="Supprimer ce mouvement">${iconTrash()}</button></div></td></tr>`;
    }).join('');
    return `<table><thead><tr><th><span class="date-sort-head">Date <span class="date-sort-controls"><button type="button" class="date-sort-btn ${sortOrder==='asc'?'active':''}" data-action="sort-bysupplier-date" data-order="asc" title="Ordre croissant">↑</button><button type="button" class="date-sort-btn ${sortOrder==='desc'?'active':''}" data-action="sort-bysupplier-date" data-order="desc" title="Ordre décroissant">↓</button></span></span></th><th>Type</th><th class="num">USD</th><th class="num">Taux</th><th class="num">Transaction FCFA</th><th class="num">Paiement</th><th class="num">Solde restant</th><th>Annulée le</th><th></th></tr></thead><tbody>${rows}</tbody></table>${renderPagination(entries.length,state.supplierHistoryPage,15,'supplier-history-page')}`;
  }

  function renderBySupplier(){
    const el=document.getElementById('view-suppliers');
    const suppliers=aggregateBySupplier().sort((a,b)=>a.nom.localeCompare(b.nom));
    if(!suppliers.length){return;}
    const q=state.bySupplierSearch.trim().toLowerCase();
    const filtered=q?suppliers.filter(s=>s.nom.toLowerCase().includes(q)||String(s.supplier?.telephone||'').toLowerCase().includes(q)):suppliers;
    const chips=filtered.map(s=>`<button class="client-chip ${state.selectedSupplier===s.id?'active':''}" data-action="select-supplier" data-key="${s.id}">${esc(s.nom)} <span class="n">(${s.transactions.length})</span></button>`).join('');
    const selected=state.selectedSupplier?suppliers.find(s=>s.id===state.selectedSupplier):null;
    let detail='';
    if(selected){
      detail=`<div class="summary-row">
        <div class="stat-card"><div class="stat-label">Transactions</div><div class="stat-value">${selected.transactions.length}</div></div>
        <div class="stat-card"><div class="stat-label">Total USD</div><div class="stat-value">${formatUSD(selected.totalUSD)}</div></div>
        <div class="stat-card"><div class="stat-label">Total dû</div><div class="stat-value gold">${formatFCFA(selected.totalFCFA)}</div></div>
        <div class="stat-card"><div class="stat-label">${selected.totalRestant<-0.009?'Le fournisseur nous doit':selected.totalRestant>0.009?'Reste à payer':'Solde'}</div><div class="stat-value ${selected.totalRestant>0.009?'red':selected.totalRestant<-0.009?'gold':''}">${formatFCFA(Math.abs(selected.totalRestant))}</div></div>
      </div>
      <div class="panel supplier-history-panel"><div class="panel-head"><div><h2>Historique du compte ${esc(selected.nom)}</h2><p style="color:var(--ink-muted);font-size:12.5px;margin-top:4px;">Transactions et paiements fournisseurs réunis dans l’ordre chronologique.</p></div><div class="row-actions">
        <button class="btn btn-ghost btn-sm" data-action="print-view" data-view="bysupplier">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="bysupplier">PDF</button>
        <button class="btn btn-gold btn-sm" data-action="supplier-transaction" data-key="${selected.id}">Nouvelle transaction</button><button class="btn btn-ghost btn-sm" data-action="bulk-supplier-transactions" data-key="${selected.id}">Transactions multiples</button><button class="btn btn-primary btn-sm" data-action="pay-supplier" data-key="${selected.id}">Ajouter un paiement</button>
      </div></div>
      <div class="filters" style="align-items:end;"><div><label for="bySupplierDateFrom" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Du</label><input type="date" id="bySupplierDateFrom" value="${esc(state.bySupplierDateFrom)}"></div><div><label for="bySupplierDateTo" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Au</label><input type="date" id="bySupplierDateTo" value="${esc(state.bySupplierDateTo)}"></div><button class="btn btn-ghost btn-sm" data-action="clear-bysupplier-dates">Réinitialiser les dates</button></div>
      ${renderSupplierLedger(selected.id,state.bySupplierDateFrom,state.bySupplierDateTo,state.bySupplierSortOrder,state.supplierHistoryPage)}</div>`;
    }else detail=`<div class="panel">${emptyState('Sélectionnez un fournisseur','Choisissez un fournisseur pour consulter son compte complet.')}</div>`;
    el.insertAdjacentHTML('beforeend', `<div class="panel"><div class="panel-head"><h2>Compte et historique fournisseur</h2></div><p style="color:var(--ink-muted);font-size:13px;">Utilisez le bouton Détails dans le répertoire pour consulter le compte d’un fournisseur.</p></div>${detail}`);
    wrapTableInScroll(el);
  }


  /* ============================================================
     5B. COMPTES SWIFT MULTIPLES
     ============================================================ */
  function currentSwiftAccount(){
    let account=state.swiftAccounts.find(a=>a.id===state.selectedSwiftAccountId)||state.swiftAccounts[0]||null;
    if(account && state.selectedSwiftAccountId!==account.id)state.selectedSwiftAccountId=account.id;
    return account;
  }
  function swiftAdjustment(){return Math.max(0,toNumber(currentSwiftAccount()?.adjustment??4));}
  function computeSwiftUsdTaux(usd,taux){
    const u=toNumber(usd),t=toNumber(taux),a=swiftAdjustment(),den=t-a;
    if(u<=0||t<=0||den<=0)return 0;
    return round2((u*t)/den);
  }
  function sortedSwiftOperations(){
    return [...(currentSwiftAccount()?.operations||[])].sort((a,b)=>a.date!==b.date?(a.date<b.date?-1:1):(a.createdAt||'').localeCompare(b.createdAt||''));
  }
  function swiftLedger(){
    let due=0,paid=0;
    return sortedSwiftOperations().map(op=>{
      const computed=op.type==='transaction'?computeSwiftUsdTaux(op.usd,op.taux):0;
      if(op.type==='transaction'){if(!op.annulee)due=round2(due+computed);} else paid=round2(paid+toNumber(op.montantPaye));
      return {...op,computed,mtDu:due,mtPayeCumule:paid,restant:round2(due-paid)};
    });
  }
  function swiftTotals(){
    const ledger=swiftLedger();
    if(!ledger.length)return {due:0,paid:0,restant:0};
    const last=ledger[ledger.length-1];return {due:last.mtDu,paid:last.mtPayeCumule,restant:last.restant};
  }
  function getSwiftOperation(id){return (currentSwiftAccount()?.operations||[]).find(x=>x.id===id)||null;}
  function currentSwiftPage(){const a=currentSwiftAccount();return a?Math.max(1,Number(state.swiftPageByAccount[a.id])||1):1;}
  function setCurrentSwiftPage(page){const a=currentSwiftAccount();if(a)state.swiftPageByAccount[a.id]=Math.max(1,Number(page)||1);}
  function swiftDateFrom(){const a=currentSwiftAccount();return a?(state.swiftDateFromByAccount[a.id]||''):'';}
  function swiftDateTo(){const a=currentSwiftAccount();return a?(state.swiftDateToByAccount[a.id]||''):'';}
  function swiftSortOrder(){const a=currentSwiftAccount();return a&&state.swiftSortOrderByAccount[a.id]==='desc'?'desc':'asc';}
  function setSwiftDateFrom(value){const a=currentSwiftAccount();if(a)state.swiftDateFromByAccount[a.id]=value||'';}
  function setSwiftDateTo(value){const a=currentSwiftAccount();if(a)state.swiftDateToByAccount[a.id]=value||'';}
  function setSwiftSortOrder(value){const a=currentSwiftAccount();if(a)state.swiftSortOrderByAccount[a.id]=value==='desc'?'desc':'asc';}
  function filteredSwiftLedger(){let rows=swiftLedger();const from=swiftDateFrom(),to=swiftDateTo();if(from)rows=rows.filter(x=>x.date>=from);if(to)rows=rows.filter(x=>x.date<=to);if(swiftSortOrder()==='desc')rows=[...rows].reverse();return rows;}
  function setSwiftPageToLast(){setCurrentSwiftPage(Math.max(1,Math.ceil(filteredSwiftLedger().length/10)));}
  function addSwiftTransaction(data){
    const account=currentSwiftAccount();if(!account)return {ok:false,message:'Compte Swift introuvable.'};
    const date=data.date||todayISO(),usd=round2(data.usd),taux=toNumber(data.taux);
    if(usd<=0)return {ok:false,message:'Le montant USD doit être supérieur à 0.'};
    if(taux<=swiftAdjustment())return {ok:false,message:`Le taux doit être supérieur au paramètre (${formatTaux(swiftAdjustment())}).`};
    const now=new Date().toISOString();account.operations.push({id:makeId('swf'),date,type:'transaction',nom:normalizeName(data.nom||''),usd,taux,montantPaye:0,annulee:false,dateAnnulation:'',createdAt:now,updatedAt:now});account.updatedAt=now;
    return {ok:true};
  }
  function addSwiftPayment(data){
    const account=currentSwiftAccount();if(!account)return {ok:false,message:'Compte Swift introuvable.'};
    const montant=round2(data.montantPaye);if(montant<=0)return {ok:false,message:'Le montant payé doit être supérieur à 0.'};
    const now=new Date().toISOString();account.operations.push({id:makeId('swf'),date:data.date||todayISO(),type:'paiement',nom:normalizeName(data.nom||''),usd:0,taux:0,montantPaye:montant,createdAt:now,updatedAt:now});account.updatedAt=now;
    return {ok:true};
  }
  function updateSwiftOperation(id,data){
    const op=getSwiftOperation(id),account=currentSwiftAccount();if(!op||!account)return {ok:false,message:'Mouvement introuvable.'};
    if(op.type==='transaction'){
      const usd=round2(data.usd),taux=toNumber(data.taux);if(usd<=0)return {ok:false,message:'Le montant USD doit être supérieur à 0.'};
      if(taux<=swiftAdjustment())return {ok:false,message:`Le taux doit être supérieur au paramètre (${formatTaux(swiftAdjustment())}).`};op.usd=usd;op.taux=taux;
    }else{const montant=round2(data.montantPaye);if(montant<=0)return {ok:false,message:'Le montant payé doit être supérieur à 0.'};op.montantPaye=montant;}
    op.date=data.date||op.date;op.nom=normalizeName(data.nom||'');op.updatedAt=new Date().toISOString();account.updatedAt=op.updatedAt;return {ok:true};
  }
  function deleteSwiftOperation(id){const a=currentSwiftAccount();if(!a)return;a.operations=a.operations.filter(x=>x.id!==id);a.updatedAt=new Date().toISOString();}
  function toggleSwiftTransactionCancellation(id){const op=getSwiftOperation(id),a=currentSwiftAccount();if(!op||op.type!=='transaction'||!a)return false;op.annulee=!op.annulee;op.dateAnnulation=op.annulee?todayISO():'';op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return true;}
  function createSwiftAccount(name){
    const clean=normalizeName(name);if(!clean)return {ok:false,message:'Le nom de l’onglet est obligatoire.'};
    if(state.swiftAccounts.some(a=>a.name.toLowerCase()===clean.toLowerCase()))return {ok:false,message:'Un onglet Swift porte déjà ce nom.'};
    const now=new Date().toISOString(),account={id:makeId('swacc'),name:clean,adjustment:4,operations:[],createdAt:now,updatedAt:now};state.swiftAccounts.push(account);state.selectedSwiftAccountId=account.id;state.activeTab='swift-ibrahim';state.swiftPageByAccount[account.id]=1;return {ok:true,account};
  }
  function renameSwiftAccount(id,name){
    const clean=normalizeName(name),account=state.swiftAccounts.find(a=>a.id===id);if(!account)return {ok:false,message:'Onglet Swift introuvable.'};
    if(!clean)return {ok:false,message:'Le nom de l’onglet est obligatoire.'};
    if(state.swiftAccounts.some(a=>a.id!==id&&a.name.toLowerCase()===clean.toLowerCase()))return {ok:false,message:'Un onglet Swift porte déjà ce nom.'};
    account.name=clean;account.updatedAt=new Date().toISOString();return {ok:true,account};
  }
  function renderSwiftNav(){
    const root=document.getElementById('swiftNavItems');if(!root)return;
    root.innerHTML=state.swiftAccounts.map(a=>`<button class="nav-item nav-subitem ${state.activeTab==='swift-ibrahim'&&state.selectedSwiftAccountId===a.id?'active':''}" data-action="select-swift-account" data-key="${esc(a.id)}"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8h13l-3-3"/><path d="M20 16H7l3 3"/><circle cx="12" cy="12" r="9"/></svg>${esc(a.name)}</button>`).join('');
  }
  function renderSwiftIbrahim(){
    const el=document.getElementById('view-swift-ibrahim');if(!el)return;const account=currentSwiftAccount();
    if(!account){el.innerHTML=`<div class="panel">${emptyState('Aucun onglet Swift','Créez un nouvel onglet Swift depuis le menu.')}</div>`;return;}
    const totals=swiftTotals(),ledger=filteredSwiftLedger(),meta=paginationMeta(ledger.length,currentSwiftPage(),10);setCurrentSwiftPage(meta.page);const pageRows=ledger.slice(meta.start,meta.end),sortOrder=swiftSortOrder();
    const rows=pageRows.map(x=>`<tr class="${x.type==='transaction'&&x.annulee?'transaction-cancelled':''}"><td class="mono">${formatDateFR(x.date)}</td><td><span class="badge ${x.type==='transaction'?(x.annulee?'badge-non_regle':'badge-partiel'):'badge-regle'}">${x.type==='transaction'?(x.annulee?'Transaction annulée':'Transaction'):'Paiement'}</span></td><td class="mono num">${x.type==='transaction'?toNumber(x.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2}):'—'}</td><td class="mono num">${x.type==='transaction'?formatTaux(x.taux):'—'}</td><td class="mono num">${x.type==='transaction'?formatFCFANumber(x.computed):'—'}</td><td class="mono num">${formatFCFANumber(x.mtDu)}</td><td class="mono num">${x.type==='paiement'?formatFCFANumber(x.montantPaye):'—'}</td><td class="mono num" style="font-weight:600;${x.restant>0.009?'color:var(--red);':x.restant<-.009?'color:var(--gold);':'color:var(--green);'}">${formatFCFANumber(x.restant)}</td><td class="cancel-date">${x.type==='transaction'&&x.annulee?formatDateFR(x.dateAnnulation):'—'}</td><td><div class="row-actions">${x.type==='transaction'?`<button class="icon-btn ${x.annulee?'restore-tx':'cancel-tx'}" data-action="toggle-swift-transaction-cancel" data-id="${x.id}" title="${x.annulee?'Réactiver la transaction':'Annuler la transaction'}">${x.annulee?'↺':'✕'}</button>`:''}<button class="icon-btn" data-action="edit-swift" data-id="${x.id}" title="Modifier">${iconEdit()}</button>${x.type==='paiement'?`<button class="icon-btn del" data-action="delete-swift" data-id="${x.id}" title="Supprimer le paiement">${iconTrash()}</button>`:''}</div></td></tr>`).join('');
    const formula=`(USD × Taux) ÷ (Taux − ${formatTaux(swiftAdjustment())})`;
    el.innerHTML=`<div class="stat-grid"><div class="stat-card"><div class="stat-label">Total Mt_dû</div><div class="stat-value gold">${formatFCFANumber(totals.due)}</div></div><div class="stat-card"><div class="stat-label">Total Mt_payé</div><div class="stat-value">${formatFCFANumber(totals.paid)}</div></div><div class="stat-card"><div class="stat-label">Restant</div><div class="stat-value ${totals.restant>0.009?'red':totals.restant<-.009?'green':''}">${formatFCFANumber(totals.restant)}</div></div><div class="stat-card"><div class="stat-label">Paramètre</div><div class="stat-value">${formatTaux(swiftAdjustment())}</div></div></div>
    <div class="panel"><div class="panel-head"><div><h2>${esc(account.name)}</h2><p style="color:var(--ink-muted);font-size:12.5px;margin-top:4px;">Transactions et paiements dans un même journal chronologique.</p></div><div class="swift-actions"><button class="btn btn-ghost btn-sm" data-action="rename-swift-account">Renommer</button><button class="btn btn-gold btn-sm" data-action="new-swift-transaction">${iconPlusSmall()} Nouvelle transaction</button><button class="btn btn-ghost btn-sm" data-action="bulk-swift-transactions">Transactions multiples</button><button class="btn btn-primary btn-sm" data-action="new-swift-payment">Nouveau paiement</button><button class="btn btn-ghost btn-sm" data-action="swift-settings">Paramètre</button><button class="btn btn-ghost btn-sm" data-action="print-view" data-view="swift-ibrahim">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="swift-ibrahim">PDF</button></div></div><div class="swift-formula"><strong>Formule actuelle :</strong> USD×Taux calculé = ${esc(formula)}</div>
    <div class="filters" style="align-items:end;"><div><label for="swiftDateFrom" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Du</label><input type="date" id="swiftDateFrom" value="${esc(swiftDateFrom())}"></div><div><label for="swiftDateTo" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Au</label><input type="date" id="swiftDateTo" value="${esc(swiftDateTo())}"></div><button class="btn btn-ghost btn-sm" data-action="clear-swift-dates">Réinitialiser les dates</button></div>
    ${ledger.length?`<table><thead><tr><th><span class="date-sort-head">Date <span class="date-sort-controls"><button type="button" class="date-sort-btn ${sortOrder==='asc'?'active':''}" data-action="sort-swift-date" data-order="asc" title="Ordre croissant">↑</button><button type="button" class="date-sort-btn ${sortOrder==='desc'?'active':''}" data-action="sort-swift-date" data-order="desc" title="Ordre décroissant">↓</button></span></span></th><th>Type</th><th class="num">USD</th><th class="num">Taux</th><th class="num">USD×Taux</th><th class="num">Mt_dû</th><th class="num">Mt_payé</th><th class="num">Restant</th><th>Annulée le</th><th></th></tr></thead><tbody>${rows}</tbody></table>${renderPagination(ledger.length,meta.page,10,'swift-page')}`:emptyState('Aucun mouvement','Aucun mouvement ne correspond à la période sélectionnée.')}</div>`;wrapTableInScroll(el);
  }


  function allCancelledSwiftTransactions(){
    const out=[];
    state.swiftAccounts.forEach(account=>{
      (account.operations||[]).forEach(op=>{
        if(op.type==='transaction'&&op.annulee){
          out.push({...op,accountId:account.id,accountName:account.name,computed:computeSwiftUsdTaux(op.usd,op.taux)});
        }
      });
    });
    return out.sort((a,b)=>a.dateAnnulation!==b.dateAnnulation?(a.dateAnnulation<b.dateAnnulation?1:-1):(a.date<b.date?1:-1));
  }
  function renderSwiftCancelled(){
    const el=document.getElementById('view-swift-cancelled');if(!el)return;
    const q=String(state.swiftCancelledSearch||'').trim().toLowerCase();
    let rows=allCancelledSwiftTransactions();
    if(q)rows=rows.filter(x=>cancelledSearchMatch(q,x.usd,x.accountName));
    const body=rows.map(x=>`<tr class="transaction-cancelled"><td class="mono">${formatDateFR(x.date)}</td><td class="client-cell">${esc(x.accountName)}</td><td class="mono num">${toNumber(x.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td class="mono num">${formatTaux(x.taux)}</td><td class="mono num">${formatFCFANumber(x.computed)}</td><td class="cancel-date">${formatDateFR(x.dateAnnulation)}</td><td><div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="open-swift-cancelled-account" data-account-id="${esc(x.accountId)}">Détails</button><button class="btn btn-primary btn-sm" data-action="restore-swift-cancelled" data-account-id="${esc(x.accountId)}" data-id="${esc(x.id)}">Réactiver</button></div></td></tr>`).join('');
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>Swifts annulés</h2></div><div class="filters"><input type="text" id="swiftCancelledSearch" placeholder="Rechercher par USD ou compte Swift..." value="${esc(state.swiftCancelledSearch)}"></div>${rows.length?`<table><thead><tr><th>Date</th><th>Compte Swift</th><th class="num">USD</th><th class="num">Taux</th><th class="num">USD×Taux</th><th>Annulée le</th><th></th></tr></thead><tbody>${body}</tbody></table>`:emptyState('Aucun Swift annulé','Aucune transaction Swift annulée ne correspond à la recherche.')}</div>`;
    wrapTableInScroll(el);
  }
  function restoreSwiftCancelled(accountId,operationId){
    const account=state.swiftAccounts.find(a=>a.id===accountId);if(!account)return false;
    const op=(account.operations||[]).find(x=>x.id===operationId&&x.type==='transaction');if(!op||!op.annulee)return false;
    op.annulee=false;op.dateAnnulation='';op.updatedAt=new Date().toISOString();account.updatedAt=op.updatedAt;return true;
  }

  /* ============================================================
     5C. NAVIGATION GROUPÉE & COMPTES BANQUE
     ============================================================ */
  function renderNavGroups(){
    ['clients','suppliers','swift','bank','tt'].forEach(group=>{
      const el=document.getElementById(group+'NavGroup');if(!el)return;
      const open=state.navGroupsOpen[group]!==false;el.classList.toggle('collapsed',!open);
      const chev=el.querySelector('.chev');if(chev)chev.textContent=open?'▾':'▸';
    });
  }
  function currentBankAccount(){
    let account=state.bankAccounts.find(a=>a.id===state.selectedBankAccountId)||state.bankAccounts[0]||null;
    if(account&&state.selectedBankAccountId!==account.id)state.selectedBankAccountId=account.id;
    return account;
  }
  function currentBankPage(){const a=currentBankAccount();return a?Math.max(1,Number(state.bankPageByAccount[a.id])||1):1;}
  function setCurrentBankPage(page){const a=currentBankAccount();if(a)state.bankPageByAccount[a.id]=Math.max(1,Number(page)||1);}
  function bankDateFrom(){const a=currentBankAccount();return a?(state.bankDateFromByAccount[a.id]||''):'';}
  function bankDateTo(){const a=currentBankAccount();return a?(state.bankDateToByAccount[a.id]||''):'';}
  function bankSortOrder(){const a=currentBankAccount();return a&&state.bankSortOrderByAccount[a.id]==='desc'?'desc':'asc';}
  function bankDashboardDate(){const a=currentBankAccount();return a?(state.bankDashboardDateByAccount[a.id]||''):'';}
  function setBankDateFrom(v){const a=currentBankAccount();if(a)state.bankDateFromByAccount[a.id]=v||'';}
  function setBankDateTo(v){const a=currentBankAccount();if(a)state.bankDateToByAccount[a.id]=v||'';}
  function setBankSortOrder(v){const a=currentBankAccount();if(a)state.bankSortOrderByAccount[a.id]=v==='desc'?'desc':'asc';}
  function setBankDashboardDate(v){const a=currentBankAccount();if(a)state.bankDashboardDateByAccount[a.id]=v||'';}
  function getBankOperation(id){return (currentBankAccount()?.operations||[]).find(x=>x.id===id)||null;}
  function sortedBankOperations(){return [...(currentBankAccount()?.operations||[])].sort((a,b)=>a.date!==b.date?(a.date<b.date?-1:1):(a.createdAt||'').localeCompare(b.createdAt||''));}
  function bankLedger(){
    let totalFCFA=0,totalUSD=0;
    return sortedBankOperations().map(op=>{
      const computed=round2(toNumber(op.usd)*toNumber(op.taux));
      if(!op.annulee){totalFCFA=round2(totalFCFA+computed);totalUSD=round2(totalUSD+toNumber(op.usd));}
      return {...op,computed,totalFCFA,totalUSD};
    });
  }
  function filteredBankLedger(){let rows=bankLedger();const from=bankDateFrom(),to=bankDateTo();if(from)rows=rows.filter(x=>x.date>=from);if(to)rows=rows.filter(x=>x.date<=to);if(bankSortOrder()==='desc')rows=[...rows].reverse();return rows;}
  function bankDashboardTotals(){
    const day=bankDashboardDate();let rows=bankLedger().filter(x=>!x.annulee);if(day)rows=rows.filter(x=>x.date===day);
    return {fcfa:round2(rows.reduce((s,x)=>s+x.computed,0)),usd:round2(rows.reduce((s,x)=>s+toNumber(x.usd),0)),fait:rows.filter(x=>x.fait).length,nonFait:rows.filter(x=>!x.fait).length};
  }
  function addBankOperation(data){
    const account=currentBankAccount();if(!account)return {ok:false,message:'Compte Banque introuvable.'};
    const usd=round2(data.usd),taux=toNumber(data.taux);if(usd<=0)return {ok:false,message:'Le montant USD doit être supérieur à 0.'};if(taux<=0)return {ok:false,message:'Le taux doit être supérieur à 0.'};
    const now=new Date().toISOString();account.operations.push({id:makeId('bnkop'),date:data.date||todayISO(),nom:normalizeName(data.nom||''),usd,taux,fait:!!data.fait,annulee:false,dateAnnulation:'',createdAt:now,updatedAt:now});account.updatedAt=now;return {ok:true};
  }
  function updateBankOperation(id,data){const op=getBankOperation(id),a=currentBankAccount();if(!op||!a)return {ok:false,message:'Opération Banque introuvable.'};const usd=round2(data.usd),taux=toNumber(data.taux);if(usd<=0)return {ok:false,message:'Le montant USD doit être supérieur à 0.'};if(taux<=0)return {ok:false,message:'Le taux doit être supérieur à 0.'};op.date=data.date||op.date;op.nom=normalizeName(data.nom||'');op.usd=usd;op.taux=taux;op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return {ok:true};}
  function toggleBankDone(id){const op=getBankOperation(id),a=currentBankAccount();if(!op||!a||op.annulee)return false;op.fait=!op.fait;op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return true;}
  function toggleBankCancellation(id){const op=getBankOperation(id),a=currentBankAccount();if(!op||!a)return false;op.annulee=!op.annulee;op.dateAnnulation=op.annulee?todayISO():'';op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return true;}
  function createBankAccount(name){const clean=normalizeName(name);if(!clean)return {ok:false,message:'Le nom de la banque est obligatoire.'};if(state.bankAccounts.some(a=>a.name.toLowerCase()===clean.toLowerCase()))return {ok:false,message:'Une banque porte déjà ce nom.'};const now=new Date().toISOString(),account={id:makeId('bnkacc'),name:clean,operations:[],createdAt:now,updatedAt:now};state.bankAccounts.push(account);state.selectedBankAccountId=account.id;state.activeTab='bank';state.bankPageByAccount[account.id]=1;state.navGroupsOpen.bank=true;return {ok:true,account};}
  function renameBankAccount(id,name){const clean=normalizeName(name),a=state.bankAccounts.find(x=>x.id===id);if(!a)return {ok:false,message:'Banque introuvable.'};if(!clean)return {ok:false,message:'Le nom de la banque est obligatoire.'};if(state.bankAccounts.some(x=>x.id!==id&&x.name.toLowerCase()===clean.toLowerCase()))return {ok:false,message:'Une banque porte déjà ce nom.'};a.name=clean;a.updatedAt=new Date().toISOString();return {ok:true,a};}
  function renderBankNav(){const root=document.getElementById('bankNavItems');if(!root)return;root.innerHTML=state.bankAccounts.map(a=>`<button class="nav-item nav-subitem ${state.activeTab==='bank'&&state.selectedBankAccountId===a.id?'active':''}" data-action="select-bank-account" data-key="${esc(a.id)}"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="8" width="18" height="12" rx="2"/><path d="M6 8V5h12v3"/></svg>${esc(a.name)}</button>`).join('');}
  function renderBank(){
    const el=document.getElementById('view-bank');if(!el)return;const account=currentBankAccount();
    if(!account){el.innerHTML=`<div class="panel">${emptyState('Aucune banque','Créez une nouvelle banque depuis le menu Banque.')}</div>`;return;}
    const totals=bankDashboardTotals(),ledger=filteredBankLedger(),meta=paginationMeta(ledger.length,currentBankPage(),10);setCurrentBankPage(meta.page);const rows=ledger.slice(meta.start,meta.end),sort=bankSortOrder();
    const body=rows.map(x=>`<tr class="${x.annulee?'bank-cancelled':x.fait?'bank-done':''}"><td class="mono">${formatDateFR(x.date)}</td><td>${esc(x.nom||'—')}</td><td class="mono num">${toNumber(x.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td class="mono num">${formatTaux(x.taux)}</td><td class="mono num">${formatFCFA(x.computed)}</td><td class="mono num">${formatFCFA(x.totalFCFA)}</td><td class="mono num">${toNumber(x.totalUSD).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td style="text-align:center;"><input type="checkbox" data-action="toggle-bank-done" data-id="${x.id}" ${x.fait?'checked':''} ${x.annulee?'disabled':''} title="Marquer comme fait"></td><td>${x.annulee?formatDateFR(x.dateAnnulation):'—'}</td><td><div class="row-actions"><button class="icon-btn ${x.annulee?'restore-tx':'cancel-tx'}" data-action="toggle-bank-cancel" data-id="${x.id}" title="${x.annulee?'Réactiver':'Annuler'}">${x.annulee?'↺':'✕'}</button><button class="icon-btn" data-action="edit-bank-operation" data-id="${x.id}" title="Modifier">${iconEdit()}</button></div></td></tr>`).join('');
    el.innerHTML=`<div class="filters" style="align-items:end;"><div><label for="bankDashboardDate" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Jour du tableau de bord</label><input type="date" id="bankDashboardDate" value="${esc(bankDashboardDate())}"></div><button class="btn btn-ghost btn-sm" data-action="clear-bank-dashboard-date">Réinitialiser</button></div>
    <div class="stat-grid"><div class="stat-card"><div class="stat-label">Total Swift</div><div class="stat-value">${toNumber(totals.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</div></div><div class="stat-card"><div class="stat-label">Total FCFA</div><div class="stat-value gold">${formatFCFA(totals.fcfa)}</div></div><div class="stat-card"><div class="stat-label">Swift Faits</div><div class="stat-value">${totals.fait}</div></div><div class="stat-card"><div class="stat-label">Swift non Faits</div><div class="stat-value red">${totals.nonFait}</div></div></div>
    <div class="panel"><div class="panel-head"><div><h2>${esc(account.name)}</h2><p style="color:var(--ink-muted);font-size:12.5px;margin-top:4px;">Opérations bancaires avec cumul FCFA, cumul USD et état Fait.</p></div><div class="swift-actions"><button class="btn btn-ghost btn-sm" data-action="rename-bank-account">Renommer</button><button class="btn btn-gold btn-sm" data-action="new-bank-operation">${iconPlusSmall()} Nouvelle transaction</button><button class="btn btn-ghost btn-sm" data-action="bulk-bank-operations">Transactions multiples</button><button class="btn btn-ghost btn-sm" data-action="print-view" data-view="bank">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="bank">PDF</button></div></div>
    <div class="filters" style="align-items:end;"><div><label for="bankDateFrom" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Du</label><input type="date" id="bankDateFrom" value="${esc(bankDateFrom())}"></div><div><label for="bankDateTo" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Au</label><input type="date" id="bankDateTo" value="${esc(bankDateTo())}"></div><button class="btn btn-ghost btn-sm" data-action="clear-bank-dates">Réinitialiser les dates</button></div>
    ${ledger.length?`<table><thead><tr><th><span class="date-sort-head">Date <span class="date-sort-controls"><button class="date-sort-btn ${sort==='asc'?'active':''}" data-action="sort-bank-date" data-order="asc">↑</button><button class="date-sort-btn ${sort==='desc'?'active':''}" data-action="sort-bank-date" data-order="desc">↓</button></span></span></th><th>Nom</th><th class="num">USD</th><th class="num">Taux</th><th class="num">USD×Taux</th><th class="num">Total FCFA</th><th class="num">Total_USD</th><th>Fait</th><th>Annulée le</th><th></th></tr></thead><tbody>${body}</tbody></table>${renderPagination(ledger.length,meta.page,10,'bank-page')}`:emptyState('Aucune opération','Aucune opération ne correspond à la période sélectionnée.')}</div>`;wrapTableInScroll(el);
  }


  /* ============================================================
     5D. COMPTES TT
     ============================================================ */
  function currentTTAccount(){
    let account=state.ttAccounts.find(a=>a.id===state.selectedTTAccountId)||state.ttAccounts[0]||null;
    if(account&&state.selectedTTAccountId!==account.id)state.selectedTTAccountId=account.id;
    return account;
  }
  function currentTTPage(){const a=currentTTAccount();return a?Math.max(1,Number(state.ttPageByAccount[a.id])||1):1;}
  function setCurrentTTPage(page){const a=currentTTAccount();if(a)state.ttPageByAccount[a.id]=Math.max(1,Number(page)||1);}
  function ttDateFrom(){const a=currentTTAccount();return a?(state.ttDateFromByAccount[a.id]||''):'';}
  function ttDateTo(){const a=currentTTAccount();return a?(state.ttDateToByAccount[a.id]||''):'';}
  function ttSortOrder(){const a=currentTTAccount();return a&&state.ttSortOrderByAccount[a.id]==='desc'?'desc':'asc';}
  function ttDashboardDate(){const a=currentTTAccount();return a?(state.ttDashboardDateByAccount[a.id]||''):'';}
  function setTTDateFrom(v){const a=currentTTAccount();if(a)state.ttDateFromByAccount[a.id]=v||'';}
  function setTTDateTo(v){const a=currentTTAccount();if(a)state.ttDateToByAccount[a.id]=v||'';}
  function setTTSortOrder(v){const a=currentTTAccount();if(a)state.ttSortOrderByAccount[a.id]=v==='desc'?'desc':'asc';}
  function setTTDashboardDate(v){const a=currentTTAccount();if(a)state.ttDashboardDateByAccount[a.id]=v||'';}
  function getTTOperation(id){return (currentTTAccount()?.operations||[]).find(x=>x.id===id)||null;}
  function sortedTTOperations(){return [...(currentTTAccount()?.operations||[])].sort((a,b)=>a.date!==b.date?(a.date<b.date?-1:1):(a.createdAt||'').localeCompare(b.createdAt||''));}
  function ttRate(x,y){const d=toNumber(y);return d>0?toNumber(x)/d:0;}
  function ttRateLabel(x,y){return `${formatTaux(x)} / ${formatTaux(y)}`;}
  function ttLedger(){
    let totalUSD=0;
    return sortedTTOperations().map(op=>{
      const rate=ttRate(op.tauxX,op.tauxY),computed=round2(toNumber(op.usd)*rate);
      if(!op.annulee)totalUSD=round2(totalUSD+toNumber(op.usd));
      return {...op,rate,computed,totalUSD};
    });
  }
  function filteredTTLedger(){let rows=ttLedger();const from=ttDateFrom(),to=ttDateTo();if(from)rows=rows.filter(x=>x.date>=from);if(to)rows=rows.filter(x=>x.date<=to);if(ttSortOrder()==='desc')rows=[...rows].reverse();return rows;}
  function ttDashboardTotals(){
    const day=ttDashboardDate();let rows=ttLedger().filter(x=>!x.annulee);if(day)rows=rows.filter(x=>x.date===day);
    return {fcfa:round2(rows.reduce((s,x)=>s+x.computed,0)),usd:round2(rows.reduce((s,x)=>s+toNumber(x.usd),0)),fait:rows.filter(x=>x.fait).length,nonFait:rows.filter(x=>!x.fait).length};
  }
  function validateTTOperation(data){const usd=round2(data.usd),x=toNumber(data.tauxX),y=toNumber(data.tauxY);if(usd<=0)return {ok:false,message:'Le montant USD doit être supérieur à 0.'};if(x<=0)return {ok:false,message:'Le taux X doit être supérieur à 0.'};if(y<=0)return {ok:false,message:'Le taux Y doit être supérieur à 0.'};return {ok:true,usd,x,y};}
  function addTTOperation(data){const account=currentTTAccount();if(!account)return {ok:false,message:'Compte TT introuvable.'};const v=validateTTOperation(data);if(!v.ok)return v;const now=new Date().toISOString();account.operations.push({id:makeId('ttop'),date:data.date||todayISO(),nom:normalizeName(data.nom||''),usd:v.usd,tauxX:v.x,tauxY:v.y,fait:!!data.fait,annulee:false,dateAnnulation:'',createdAt:now,updatedAt:now});account.updatedAt=now;return {ok:true};}
  function updateTTOperation(id,data){const op=getTTOperation(id),a=currentTTAccount();if(!op||!a)return {ok:false,message:'Opération Compte TT introuvable.'};const v=validateTTOperation(data);if(!v.ok)return v;op.date=data.date||op.date;op.nom=normalizeName(data.nom||'');op.usd=v.usd;op.tauxX=v.x;op.tauxY=v.y;op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return {ok:true};}
  function toggleTTDone(id){const op=getTTOperation(id),a=currentTTAccount();if(!op||!a||op.annulee)return false;op.fait=!op.fait;op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return true;}
  function toggleTTCancellation(id){const op=getTTOperation(id),a=currentTTAccount();if(!op||!a)return false;op.annulee=!op.annulee;op.dateAnnulation=op.annulee?todayISO():'';op.updatedAt=new Date().toISOString();a.updatedAt=op.updatedAt;return true;}
  function createTTAccount(name){const clean=normalizeName(name);if(!clean)return {ok:false,message:'Le nom du Compte TT est obligatoire.'};if(state.ttAccounts.some(a=>a.name.toLowerCase()===clean.toLowerCase()))return {ok:false,message:'Un Compte TT porte déjà ce nom.'};const now=new Date().toISOString(),account={id:makeId('ttacc'),name:clean,operations:[],createdAt:now,updatedAt:now};state.ttAccounts.push(account);state.selectedTTAccountId=account.id;state.activeTab='tt';state.ttPageByAccount[account.id]=1;state.navGroupsOpen.tt=true;return {ok:true,account};}
  function renameTTAccount(id,name){const clean=normalizeName(name),a=state.ttAccounts.find(x=>x.id===id);if(!a)return {ok:false,message:'Compte TT introuvable.'};if(!clean)return {ok:false,message:'Le nom du Compte TT est obligatoire.'};if(state.ttAccounts.some(x=>x.id!==id&&x.name.toLowerCase()===clean.toLowerCase()))return {ok:false,message:'Un Compte TT porte déjà ce nom.'};a.name=clean;a.updatedAt=new Date().toISOString();return {ok:true,a};}
  function renderTTNav(){const root=document.getElementById('ttNavItems');if(!root)return;root.innerHTML=state.ttAccounts.map(a=>`<button class="nav-item nav-subitem ${state.activeTab==='tt'&&state.selectedTTAccountId===a.id?'active':''}" data-action="select-tt-account" data-key="${esc(a.id)}"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 9h10"/></svg>${esc(a.name)}</button>`).join('');}
  function renderTT(){
    const el=document.getElementById('view-tt');if(!el)return;const account=currentTTAccount();
    if(!account){el.innerHTML=`<div class="panel">${emptyState('Aucun Compte TT','Créez un nouveau Compte TT depuis le menu.')}</div>`;return;}
    const totals=ttDashboardTotals(),ledger=filteredTTLedger(),meta=paginationMeta(ledger.length,currentTTPage(),10);setCurrentTTPage(meta.page);const rows=ledger.slice(meta.start,meta.end),sort=ttSortOrder();
    const body=rows.map(x=>`<tr class="${x.annulee?'bank-cancelled':x.fait?'bank-done':''}"><td class="mono">${formatDateFR(x.date)}</td><td>${esc(x.nom||'—')}</td><td class="mono num">${toNumber(x.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td class="mono num">${esc(ttRateLabel(x.tauxX,x.tauxY))}</td><td class="mono num">${formatFCFANumber(x.computed)}</td><td class="mono num">${toNumber(x.totalUSD).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td style="text-align:center;"><input type="checkbox" data-action="toggle-tt-done" data-id="${x.id}" ${x.fait?'checked':''} ${x.annulee?'disabled':''} title="Marquer comme fait"></td><td>${x.annulee?formatDateFR(x.dateAnnulation):'—'}</td><td><div class="row-actions"><button class="icon-btn ${x.annulee?'restore-tx':'cancel-tx'}" data-action="toggle-tt-cancel" data-id="${x.id}" title="${x.annulee?'Réactiver':'Annuler'}">${x.annulee?'↺':'✕'}</button><button class="icon-btn" data-action="edit-tt-operation" data-id="${x.id}" title="Modifier">${iconEdit()}</button></div></td></tr>`).join('');
    el.innerHTML=`<div class="filters" style="align-items:end;"><div><label for="ttDashboardDate" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Jour du tableau de bord</label><input type="date" id="ttDashboardDate" value="${esc(ttDashboardDate())}"></div><button class="btn btn-ghost btn-sm" data-action="clear-tt-dashboard-date">Réinitialiser</button></div>
    <div class="stat-grid"><div class="stat-card"><div class="stat-label">Total HT</div><div class="stat-value">${toNumber(totals.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</div></div><div class="stat-card"><div class="stat-label">Total TTC</div><div class="stat-value gold">${formatFCFANumber(totals.fcfa)}</div></div><div class="stat-card"><div class="stat-label">Swift Faits</div><div class="stat-value">${totals.fait}</div></div><div class="stat-card"><div class="stat-label">Swift Non Faits</div><div class="stat-value red">${totals.nonFait}</div></div></div>
    <div class="panel"><div class="panel-head"><div><h2>${esc(account.name)}</h2><p style="color:var(--ink-muted);font-size:12.5px;margin-top:4px;">Compte TT avec taux X / Y, cumul USD et état Fait.</p></div><div class="swift-actions"><button class="btn btn-ghost btn-sm" data-action="rename-tt-account">Renommer</button><button class="btn btn-gold btn-sm" data-action="new-tt-operation">${iconPlusSmall()} Nouvelle transaction</button><button class="btn btn-ghost btn-sm" data-action="bulk-tt-operations">Transactions multiples</button><button class="btn btn-ghost btn-sm" data-action="print-view" data-view="tt">Imprimer</button><button class="btn btn-primary btn-sm" data-action="pdf-view" data-view="tt">PDF</button></div></div>
    <div class="filters" style="align-items:end;"><div><label for="ttDateFrom" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Du</label><input type="date" id="ttDateFrom" value="${esc(ttDateFrom())}"></div><div><label for="ttDateTo" style="display:block;font-size:12px;font-weight:600;margin-bottom:5px;">Au</label><input type="date" id="ttDateTo" value="${esc(ttDateTo())}"></div><button class="btn btn-ghost btn-sm" data-action="clear-tt-dates">Réinitialiser les dates</button></div>
    ${ledger.length?`<table><thead><tr><th><span class="date-sort-head">Date <span class="date-sort-controls"><button class="date-sort-btn ${sort==='asc'?'active':''}" data-action="sort-tt-date" data-order="asc">↑</button><button class="date-sort-btn ${sort==='desc'?'active':''}" data-action="sort-tt-date" data-order="desc">↓</button></span></span></th><th>Nom</th><th class="num">USD</th><th class="num">Taux = X / Y</th><th class="num">USD×Taux</th><th class="num">Total_USD</th><th>Fait</th><th>Annulée le</th><th></th></tr></thead><tbody>${body}</tbody></table>${renderPagination(ledger.length,meta.page,10,'tt-page')}`:emptyState('Aucune opération','Aucune opération ne correspond à la période sélectionnée.')}</div>`;wrapTableInScroll(el);
  }

  function allCancelledTTOperations(){
    const out=[];
    state.ttAccounts.forEach(account=>{
      (account.operations||[]).forEach(op=>{
        if(op.annulee){
          const rate=ttRate(op.tauxX,op.tauxY);
          out.push({...op,accountId:account.id,accountName:account.name,rate,computed:round2(toNumber(op.usd)*rate)});
        }
      });
    });
    return out.sort((a,b)=>a.dateAnnulation!==b.dateAnnulation?(a.dateAnnulation<b.dateAnnulation?1:-1):(a.date<b.date?1:-1));
  }
  function renderTTCancelled(){
    const el=document.getElementById('view-tt-cancelled');if(!el)return;
    const q=String(state.ttCancelledSearch||'').trim().toLowerCase();
    let rows=allCancelledTTOperations();
    if(q)rows=rows.filter(x=>cancelledSearchMatch(q,x.usd,x.accountName));
    const body=rows.map(x=>`<tr class="transaction-cancelled"><td class="mono">${formatDateFR(x.date)}</td><td class="client-cell">${esc(x.accountName)}</td><td class="mono num">${toNumber(x.usd).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td class="mono num">${esc(ttRateLabel(x.tauxX,x.tauxY))}</td><td class="mono num">${formatFCFANumber(x.computed)}</td><td class="cancel-date">${formatDateFR(x.dateAnnulation)}</td><td><div class="row-actions"><button class="btn btn-ghost btn-sm" data-action="open-tt-cancelled-account" data-account-id="${esc(x.accountId)}">Détails</button><button class="btn btn-primary btn-sm" data-action="restore-tt-cancelled" data-account-id="${esc(x.accountId)}" data-id="${esc(x.id)}">Réactiver</button></div></td></tr>`).join('');
    el.innerHTML=`<div class="panel"><div class="panel-head"><h2>TT annulées</h2></div><div class="filters"><input type="text" id="ttCancelledSearch" placeholder="Rechercher par USD ou Compte TT..." value="${esc(state.ttCancelledSearch)}"></div>${rows.length?`<table><thead><tr><th>Date</th><th>Compte TT</th><th class="num">USD</th><th class="num">Taux = X / Y</th><th class="num">USD×Taux</th><th>Annulée le</th><th></th></tr></thead><tbody>${body}</tbody></table>`:emptyState('Aucune TT annulée','Aucune transaction TT annulée ne correspond à la recherche.')}</div>`;
    wrapTableInScroll(el);
  }
  function restoreTTCancelled(accountId,operationId){
    const account=state.ttAccounts.find(a=>a.id===accountId);if(!account)return false;
    const op=(account.operations||[]).find(x=>x.id===operationId);if(!op||!op.annulee)return false;
    op.annulee=false;op.dateAnnulation='';op.updatedAt=new Date().toISOString();account.updatedAt=op.updatedAt;return true;
  }

  /* ============================================================
     6. MODALES
     ============================================================ */
  function showToast(message,type){const r=document.getElementById('toastRoot'),d=document.createElement('div');d.className='toast'+(type==='error'?' error':'');d.textContent=message;r.appendChild(d);setTimeout(()=>{d.style.opacity='0';setTimeout(()=>d.remove(),220);},3200);}
  function openPaymentModal(opts={}){
    const editingPayment=opts.paymentId?getPayment(opts.paymentId):null;
    let clientId=editingPayment?.clientId || opts.clientId || '';
    if(!clientId){
      clientId=state.clients[0]?.id||'';
    }
    state.modal={type:'payment',clientId,paymentId:editingPayment?.id||'',fixedClient:!!opts.fixedClient || !!editingPayment};
    renderAll();
  }

  function updatePaymentRemainingPreview(){
    if(state.modal?.type!=='payment') return;
    const amountInput=document.getElementById('p-montant');
    const preview=document.getElementById('p-restant-preview');
    const typePreview=document.getElementById('p-type-preview');
    if(!amountInput || !preview) return;
    const montant=toNumber(amountInput.value);
    if(typePreview) typePreview.value=montant<0?'Retrait':'Paiement';
    const capacity=paymentCapacity(state.modal.clientId,state.modal.paymentId||'');
    preview.value=accountBalanceLabel(round2(capacity-montant));
  }

  function openSupplierPaymentModal(opts={}){
    const editingPayment=opts.paymentId?getSupplierPayment(opts.paymentId):null;
    let supplierId=editingPayment?.supplierId||opts.supplierId||state.suppliers[0]?.id||'';
    state.modal={type:'supplier-payment',supplierId,paymentId:editingPayment?.id||'',fixedSupplier:!!opts.fixedSupplier||!!editingPayment};
    renderAll();
  }

  function openSupplierTransactionModal(opts={}){
    const editing=opts.transactionId?getSupplierTransaction(opts.transactionId):null;
    const supplierId=editing?.supplierId||opts.supplierId||state.suppliers[0]?.id||'';
    state.modal={type:'supplier-transaction',supplierId,transactionId:editing?.id||'',fixedSupplier:!!opts.fixedSupplier||!!editing};
    renderAll();
  }

  function updateSupplierPaymentRemainingPreview(){
    if(state.modal?.type!=='supplier-payment') return;
    const amountInput=document.getElementById('sp-montant');
    const preview=document.getElementById('sp-restant-preview');
    const typePreview=document.getElementById('sp-type-preview');
    if(!amountInput||!preview)return;
    const montant=toNumber(amountInput.value);
    if(typePreview)typePreview.value=montant<0?'Retrait':'Paiement';
    const capacity=supplierPaymentCapacity(state.modal.supplierId,state.modal.paymentId||'');
    preview.value=supplierAccountBalanceLabel(round2(capacity-montant));
  }

  function updateSupplierTransactionPreview(){
    if(state.modal?.type!=='supplier-transaction') return;
    const usd=document.getElementById('st-usd'),taux=document.getElementById('st-taux'),fcfa=document.getElementById('st-fcfa');
    if(usd&&taux&&fcfa)fcfa.value=formatFCFANumber(computeFCFA(usd.value,taux.value));
  }


  function clientBulkRowHTML(){
    return `<div class="party-bulk-grid" data-client-bulk-row>
      <div class="field"><label>Nom et prénom</label><input class="cb-nom" maxlength="120" placeholder="Nom du client"></div>
      <div class="field"><label>Téléphone</label><input class="cb-tel" placeholder="+223 ..."></div>
      <div class="field"><label>Email</label><input class="cb-email" type="email" placeholder="Facultatif"></div>
      <div class="field"><label>Adresse</label><input class="cb-adresse" placeholder="Facultatif"></div>
      <button type="button" class="icon-btn del bulk-remove" data-action="remove-client-bulk-row" title="Retirer cette ligne">${iconTrash()}</button>
    </div>`;
  }

  function supplierBulkRowHTML(){
    return `<div class="party-bulk-grid" data-supplier-bulk-row>
      <div class="field"><label>Nom du fournisseur</label><input class="sb-nom" maxlength="120" placeholder="Nom du fournisseur"></div>
      <div class="field"><label>Téléphone</label><input class="sb-tel" placeholder="+223 ..."></div>
      <div class="field"><label>Email</label><input class="sb-email" type="email" placeholder="Facultatif"></div>
      <div class="field"><label>Adresse</label><input class="sb-adresse" placeholder="Facultatif"></div>
      <button type="button" class="icon-btn del bulk-remove" data-action="remove-supplier-bulk-row" title="Retirer cette ligne">${iconTrash()}</button>
    </div>`;
  }

  function clientTransactionBulkRowHTML(fixedClientId=''){
    const options=state.clients.slice().sort((a,b)=>a.nom.localeCompare(b.nom)).map(c=>`<option value="${c.id}" ${fixedClientId===c.id?'selected':''}>${esc(c.nom)}</option>`).join('');
    return `<div class="transaction-bulk-grid" data-client-tx-bulk-row>
      <div class="field"><label>Date</label><input type="date" class="ctb-date" value="${todayISO()}"></div>
      <div class="field"><label>Client</label><select class="ctb-client" ${fixedClientId?'disabled':''}><option value="">— Client —</option>${options}</select></div>
      <div class="field"><label>USD</label><input type="number" class="ctb-usd" min="0" step="0.01" placeholder="0.00"></div>
      <div class="field"><label>Taux</label><input type="number" class="ctb-taux" min="0" step="0.0001" placeholder="0.0000"></div>
      <div class="field"><label>Payé</label><input type="number" class="ctb-paye" min="0" step="0.01" placeholder="Facultatif"></div>
      <button type="button" class="icon-btn del bulk-remove" data-action="remove-client-tx-bulk-row" title="Retirer cette ligne">${iconTrash()}</button>
    </div>`;
  }

  function supplierTransactionBulkRowHTML(fixedSupplierId=''){
    const options=state.suppliers.slice().sort((a,b)=>a.nom.localeCompare(b.nom)).map(s=>`<option value="${s.id}" ${fixedSupplierId===s.id?'selected':''}>${esc(s.nom)}</option>`).join('');
    return `<div class="transaction-bulk-grid" data-supplier-tx-bulk-row>
      <div class="field"><label>Date</label><input type="date" class="stb-date" value="${todayISO()}"></div>
      <div class="field"><label>Fournisseur</label><select class="stb-supplier" ${fixedSupplierId?'disabled':''}><option value="">— Fournisseur —</option>${options}</select></div>
      <div class="field"><label>USD</label><input type="number" class="stb-usd" min="0" step="0.01" placeholder="0.00"></div>
      <div class="field"><label>Taux</label><input type="number" class="stb-taux" min="0" step="0.0001" placeholder="0.0000"></div>
      <div class="field"><label>Payé</label><input type="number" class="stb-paye" min="0" step="0.01" placeholder="Facultatif"></div>
      <button type="button" class="icon-btn del bulk-remove" data-action="remove-supplier-tx-bulk-row" title="Retirer cette ligne">${iconTrash()}</button>
    </div>`;
  }


  function renderModal(){
    const root=document.getElementById('modalRoot');if(!state.modal){root.innerHTML='';return;}
    if(state.modal.type==='bank-account'){
      const account=state.modal.accountId?state.bankAccounts.find(a=>a.id===state.modal.accountId):null;
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${account?'Renommer la banque':'Nouvelle banque'}</h3><p class="desc">Chaque banque possède ses propres opérations, filtres, totaux et états Fait.</p><form id="bankAccountForm"><div class="field" data-field="name"><label for="bank-account-name">Nom de la banque</label><input id="bank-account-name" maxlength="120" value="${esc(account?.name||'')}" placeholder="Ex : Banque Dubai" autofocus><div class="error"></div></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${account?'Enregistrer':'Créer la banque'}</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='bank-operation'){
      const editing=state.modal.operationId?getBankOperation(state.modal.operationId):null;
      const vals=editing?{date:editing.date,nom:editing.nom||'',usd:editing.usd,taux:editing.taux}:{date:todayISO(),nom:'',usd:'',taux:''};
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" role="dialog" aria-modal="true"><h3>${editing?'Modifier la transaction Banque':'Nouvelle transaction Banque'}</h3><form id="bankOperationForm"><div class="row-2"><div class="field"><label for="bank-op-date">Date</label><input type="date" id="bank-op-date" value="${esc(vals.date)}"></div><div class="field"><label for="bank-op-name">Nom <span class="optional-tag">(facultatif)</span></label><input id="bank-op-name" maxlength="120" value="${esc(vals.nom)}" placeholder="Nom facultatif"></div></div><div class="row-2"><div class="field" data-field="usd"><label for="bank-op-usd">USD</label><input type="number" id="bank-op-usd" min="0" step="0.01" value="${vals.usd}" placeholder="0.00"><div class="error"></div></div><div class="field" data-field="taux"><label for="bank-op-taux">Taux</label><input type="number" id="bank-op-taux" min="0" step="0.0001" value="${vals.taux}" placeholder="0.0000"><div class="error"></div></div></div><div class="field"><label>USD×Taux</label><input type="text" id="bank-op-computed" readonly value="${formatFCFA(round2(toNumber(vals.usd)*toNumber(vals.taux)))}"></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer':'Ajouter'}</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='bank-bulk'){
      const row=()=>`<div class="bulk-grid" data-bank-bulk-row><div class="field"><label>Date</label><input type="date" class="bank-bulk-date" value="${todayISO()}"></div><div class="field"><label>Nom</label><input class="bank-bulk-name" maxlength="120" placeholder="Facultatif"></div><div class="field"><label>USD</label><input type="number" class="bank-bulk-usd" min="0" step="0.01" placeholder="0.00"></div><div class="field"><label>Taux</label><input type="number" class="bank-bulk-taux" min="0" step="0.0001" placeholder="0.0000"></div><button type="button" class="icon-btn del bulk-remove" data-action="remove-bank-bulk-row">${iconTrash()}</button></div>`;
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},row).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:900px" role="dialog" aria-modal="true"><h3>Transactions Banque multiples</h3><p class="desc">Ajoutez plusieurs opérations en une seule fois. Le nom est facultatif.</p><form id="bankBulkForm"><div id="bankBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-bank-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer toutes les transactions</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='tt-account'){
      const account=state.modal.accountId?state.ttAccounts.find(a=>a.id===state.modal.accountId):null;
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${account?'Renommer le Compte TT':'Nouveau Compte TT'}</h3><p class="desc">Chaque Compte TT possède ses propres opérations, filtres et états Fait.</p><form id="ttAccountForm"><div class="field" data-field="name"><label for="tt-account-name">Nom du Compte TT</label><input id="tt-account-name" maxlength="120" value="${esc(account?.name||'')}" placeholder="Ex : Compte TT Dubai" autofocus><div class="error"></div></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${account?'Enregistrer':'Créer le compte'}</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='tt-operation'){
      const editing=state.modal.operationId?getTTOperation(state.modal.operationId):null;
      const vals=editing?{date:editing.date,nom:editing.nom||'',usd:editing.usd,tauxX:editing.tauxX,tauxY:editing.tauxY}:{date:todayISO(),nom:'',usd:'',tauxX:'',tauxY:''};
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" role="dialog" aria-modal="true"><h3>${editing?'Modifier la transaction Compte TT':'Nouvelle transaction Compte TT'}</h3><form id="ttOperationForm"><div class="row-2"><div class="field"><label for="tt-op-date">Date</label><input type="date" id="tt-op-date" value="${esc(vals.date)}"></div><div class="field"><label for="tt-op-name">Nom <span class="optional-tag">(facultatif)</span></label><input id="tt-op-name" maxlength="120" value="${esc(vals.nom)}" placeholder="Nom facultatif"></div></div><div class="field"><label for="tt-op-usd">USD</label><input type="number" id="tt-op-usd" min="0" step="0.01" value="${vals.usd}" placeholder="0.00"></div><div class="row-2"><div class="field"><label for="tt-op-x">Taux X</label><input type="number" id="tt-op-x" min="0" step="0.0001" value="${vals.tauxX}" placeholder="X"></div><div class="field"><label for="tt-op-y">Taux Y</label><input type="number" id="tt-op-y" min="0" step="0.0001" value="${vals.tauxY}" placeholder="Y"></div></div><div class="field"><label>Taux = X / Y</label><input type="text" id="tt-op-rate" readonly value="${esc(ttRateLabel(vals.tauxX,vals.tauxY))}"></div><div class="field"><label>USD×Taux</label><input type="text" id="tt-op-computed" readonly value="${formatFCFANumber(round2(toNumber(vals.usd)*ttRate(vals.tauxX,vals.tauxY)))}"></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer':'Ajouter'}</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='tt-bulk'){
      const row=()=>`<div class="bulk-grid" data-tt-bulk-row><div class="field"><label>Date</label><input type="date" class="tt-bulk-date" value="${todayISO()}"></div><div class="field"><label>Nom</label><input class="tt-bulk-name" maxlength="120" placeholder="Facultatif"></div><div class="field"><label>USD</label><input type="number" class="tt-bulk-usd" min="0" step="0.01" placeholder="0.00"></div><div class="field"><label>X</label><input type="number" class="tt-bulk-x" min="0" step="0.0001" placeholder="X"></div><div class="field"><label>Y</label><input type="number" class="tt-bulk-y" min="0" step="0.0001" placeholder="Y"></div><button type="button" class="icon-btn del bulk-remove" data-action="remove-tt-bulk-row">${iconTrash()}</button></div>`;
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},row).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:980px" role="dialog" aria-modal="true"><h3>Transactions Compte TT multiples</h3><p class="desc">Le taux de chaque ligne est calculé par X / Y. Le nom est facultatif.</p><form id="ttBulkForm"><div id="ttBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-tt-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer toutes les transactions</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='swift-account'){
      const account=state.modal.accountId?state.swiftAccounts.find(a=>a.id===state.modal.accountId):null;
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${account?'Renommer l’onglet Swift':'Nouvel onglet Swift'}</h3><p class="desc">Chaque onglet possède ses propres transactions, paiements, paramètre et solde.</p><form id="swiftAccountForm"><div class="field" data-field="name"><label for="sw-account-name">Nom de l’onglet</label><input id="sw-account-name" maxlength="120" value="${esc(account?.name||'')}" placeholder="Ex : Swift Dubai 2" autofocus><div class="error"></div></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${account?'Enregistrer':'Créer l’onglet'}</button></div></form></div></div>`;setTimeout(()=>document.getElementById('sw-account-name')?.focus(),30);return;
    }
    if(state.modal.type==='swift-settings'){
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>Paramètre de calcul Swift</h3><p class="desc">La formule utilisée est : (USD × Taux) ÷ (Taux − paramètre).</p><form id="swiftSettingsForm"><div class="field" data-field="adjustment"><label for="sw-adjustment">Paramètre</label><input type="number" id="sw-adjustment" min="0" step="0.0001" value="${swiftAdjustment()}"><div class="error"></div><div class="hint">Valeur actuelle recommandée : 4.</div></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='swift-transaction'){
      const editing=state.modal.operationId?getSwiftOperation(state.modal.operationId):null;
      const vals=editing?{date:editing.date,nom:editing.nom||'',usd:editing.usd,taux:editing.taux}:{date:todayISO(),nom:'',usd:'',taux:''};
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" role="dialog" aria-modal="true"><h3>${editing?'Modifier la transaction Swift':'Nouvelle transaction Swift'}</h3><form id="swiftTransactionForm"><div class="row-2"><div class="field"><label for="sw-t-date">Date</label><input type="date" id="sw-t-date" value="${esc(vals.date)}"></div><div class="field"><label for="sw-t-name">Nom <span class="optional-tag">(facultatif)</span></label><input id="sw-t-name" maxlength="120" value="${esc(vals.nom)}" placeholder="Nom facultatif"></div></div><div class="row-2"><div class="field" data-field="usd"><label for="sw-t-usd">USD</label><input type="number" id="sw-t-usd" min="0" step="0.01" value="${vals.usd}" placeholder="0.00"><div class="error"></div></div><div class="field" data-field="taux"><label for="sw-t-taux">Taux</label><input type="number" id="sw-t-taux" min="0" step="0.0001" value="${vals.taux}" placeholder="0.0000"><div class="error"></div></div></div><div class="field"><label>USD×Taux calculé</label><input type="text" id="sw-t-computed" readonly value="${formatFCFANumber(computeSwiftUsdTaux(vals.usd,vals.taux))}"></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer':'Ajouter'}</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='swift-payment'){
      const editing=state.modal.operationId?getSwiftOperation(state.modal.operationId):null;
      const vals=editing?{date:editing.date,nom:editing.nom||'',montantPaye:editing.montantPaye}:{date:todayISO(),nom:'',montantPaye:''};
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${editing?'Modifier le paiement Swift':'Nouveau paiement Swift'}</h3><form id="swiftPaymentForm"><div class="row-2"><div class="field"><label for="sw-p-date">Date</label><input type="date" id="sw-p-date" value="${esc(vals.date)}"></div><div class="field"><label for="sw-p-name">Nom <span class="optional-tag">(facultatif)</span></label><input id="sw-p-name" maxlength="120" value="${esc(vals.nom)}" placeholder="Nom facultatif"></div></div><div class="field" data-field="montantPaye"><label for="sw-p-montant">Mt_payé</label><input type="number" id="sw-p-montant" min="0" step="0.01" value="${vals.montantPaye}" placeholder="0.00"><div class="error"></div></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer':'Ajouter le paiement'}</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='swift-bulk'){
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},(_,i)=>`<div class="bulk-grid" data-bulk-row><div class="field"><label>Date</label><input type="date" class="sw-bulk-date" value="${todayISO()}"></div><div class="field"><label>Nom</label><input class="sw-bulk-name" maxlength="120" placeholder="Facultatif"></div><div class="field"><label>USD</label><input type="number" class="sw-bulk-usd" min="0" step="0.01" placeholder="0.00"></div><div class="field"><label>Taux</label><input type="number" class="sw-bulk-taux" min="0" step="0.0001" placeholder="0.0000"></div><button type="button" class="icon-btn del bulk-remove" data-action="remove-swift-bulk-row" title="Retirer cette ligne">${iconTrash()}</button></div>`).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:780px" role="dialog" aria-modal="true"><h3>Ajouter plusieurs transactions Swift</h3><p class="desc">Remplissez plusieurs lignes puis enregistrez-les en une seule fois.</p><form id="swiftBulkForm"><div id="swiftBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-swift-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer toutes les transactions</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='client-bulk'){
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},()=>clientBulkRowHTML()).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:1100px" role="dialog" aria-modal="true"><h3>Ajouter plusieurs clients</h3><p class="desc">Ajoutez plusieurs clients puis enregistrez-les en une seule fois.</p><form id="clientBulkForm"><div id="clientBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-client-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer les clients</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='supplier-bulk'){
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},()=>supplierBulkRowHTML()).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:1100px" role="dialog" aria-modal="true"><h3>Ajouter plusieurs fournisseurs</h3><p class="desc">Ajoutez plusieurs fournisseurs puis enregistrez-les en une seule fois.</p><form id="supplierBulkForm"><div id="supplierBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-supplier-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer les fournisseurs</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='client-transaction-bulk'){
      if(!state.clients.length){root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal"><h3>Aucun client disponible</h3><p class="desc">Ajoutez d’abord un client.</p><div class="modal-actions"><button class="btn btn-primary" data-action="modal-cancel">Fermer</button></div></div></div>`;return;}
      const fixedClientId=state.modal.clientId||'';
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},()=>clientTransactionBulkRowHTML(fixedClientId)).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:1180px" role="dialog" aria-modal="true"><h3>Ajouter plusieurs transactions clients</h3><p class="desc">Chaque ligne peut contenir une transaction et un montant payé facultatif.</p><form id="clientTransactionBulkForm"><div id="clientTransactionBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-client-tx-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer les transactions</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='supplier-transaction-bulk'){
      if(!state.suppliers.length){root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal"><h3>Aucun fournisseur disponible</h3><p class="desc">Ajoutez d’abord un fournisseur.</p><div class="modal-actions"><button class="btn btn-primary" data-action="modal-cancel">Fermer</button></div></div></div>`;return;}
      const fixedSupplierId=state.modal.supplierId||'';
      const rows=Array.from({length:Math.max(2,state.modal.rows||3)},()=>supplierTransactionBulkRowHTML(fixedSupplierId)).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" style="max-width:1180px" role="dialog" aria-modal="true"><h3>Ajouter plusieurs transactions fournisseurs</h3><p class="desc">Chaque ligne peut contenir une transaction et un montant payé facultatif.</p><form id="supplierTransactionBulkForm"><div id="supplierTransactionBulkRows">${rows}</div><button type="button" class="btn btn-ghost btn-sm" data-action="add-supplier-tx-bulk-row">${iconPlusSmall()} Ajouter une ligne</button><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">Enregistrer les transactions</button></div></form></div></div>`;return;
    }
    if(state.modal.type==='confirm'){
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${esc(state.modal.title)}</h3><p class="desc">${esc(state.modal.message)}</p><div class="modal-actions"><button class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button class="btn btn-danger" style="background:var(--red);color:#fff;border-color:var(--red);" data-action="modal-confirm">${esc(state.modal.confirmLabel||'Confirmer')}</button></div></div></div>`;return;
    }
    if(state.modal.type==='client'){
      const editingClient=state.modal.clientId?getClient(state.modal.clientId):null;
      const vals=editingClient?{nom:editingClient.nom,telephone:editingClient.telephone,email:editingClient.email,adresse:editingClient.adresse}:{nom:'',telephone:'',email:'',adresse:''};
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${editingClient?'Modifier le client':'Nouveau client'}</h3><p class="desc">${editingClient?'Mettez à jour les informations du client.':'Créez le compte client avant de l’utiliser dans une transaction.'}</p><form id="clientForm"><div class="field" data-field="client-nom"><label for="c-nom">Nom et prénom</label><input id="c-nom" maxlength="120" placeholder="Ex : Awa Traoré" value="${esc(vals.nom)}" autofocus><div class="error"></div></div><div class="field"><label for="c-tel">Téléphone</label><input id="c-tel" placeholder="Ex : +223 70 00 00 00" value="${esc(vals.telephone)}"></div><div class="field"><label for="c-email">Email <span class="optional-tag">(facultatif)</span></label><input id="c-email" type="email" placeholder="client@exemple.com" value="${esc(vals.email)}"></div><div class="field"><label for="c-adresse">Adresse <span class="optional-tag">(facultatif)</span></label><input id="c-adresse" placeholder="Bamako, Kayes..." value="${esc(vals.adresse)}"></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editingClient?'Enregistrer les modifications':'Ajouter le client'}</button></div></form></div></div>`;setTimeout(()=>document.getElementById('c-nom')?.focus(),30);return;
    }
    if(state.modal.type==='supplier'){
      const editingSupplier=state.modal.supplierId?getSupplier(state.modal.supplierId):null;
      const vals=editingSupplier?{nom:editingSupplier.nom,telephone:editingSupplier.telephone,email:editingSupplier.email,adresse:editingSupplier.adresse}:{nom:'',telephone:'',email:'',adresse:''};
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><h3>${editingSupplier?'Modifier le fournisseur':'Nouveau fournisseur'}</h3><p class="desc">${editingSupplier?'Mettez à jour les informations du fournisseur.':'Créez un compte fournisseur pour suivre les transactions et paiements.'}</p><form id="supplierForm"><div class="field" data-field="supplier-nom"><label for="s-nom">Nom du fournisseur</label><input id="s-nom" maxlength="120" placeholder="Ex : Société Traoré SARL" value="${esc(vals.nom)}" autofocus><div class="error"></div></div><div class="field"><label for="s-tel">Téléphone</label><input id="s-tel" placeholder="Ex : +223 70 00 00 00" value="${esc(vals.telephone)}"></div><div class="field"><label for="s-email">Email <span class="optional-tag">(facultatif)</span></label><input id="s-email" type="email" placeholder="contact@exemple.com" value="${esc(vals.email)}"></div><div class="field"><label for="s-adresse">Adresse <span class="optional-tag">(facultatif)</span></label><input id="s-adresse" placeholder="Bamako, Kayes..." value="${esc(vals.adresse)}"></div><div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editingSupplier?'Enregistrer les modifications':'Ajouter le fournisseur'}</button></div></form></div></div>`;
      setTimeout(()=>document.getElementById('s-nom')?.focus(),30);return;
    }
    if(state.modal.type==='supplier-transaction'){
      if(!state.suppliers.length){root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal"><h3>Aucun fournisseur disponible</h3><p class="desc">Ajoutez d’abord un fournisseur.</p><div class="modal-actions"><button class="btn btn-primary" data-action="modal-cancel">Fermer</button></div></div></div>`;return;}
      const editing=state.modal.transactionId?getSupplierTransaction(state.modal.transactionId):null;
      if(!state.modal.supplierId||!getSupplier(state.modal.supplierId))state.modal.supplierId=state.suppliers[0].id;
      const vals=editing?{supplierId:editing.supplierId,date:editing.date,montantUSD:editing.montantUSD,taux:editing.taux,montantPaye:''}:{supplierId:state.modal.supplierId,date:todayISO(),montantUSD:'',taux:'',montantPaye:''};
      state.modal.supplierId=vals.supplierId;
      const options=state.suppliers.slice().sort((a,b)=>a.nom.localeCompare(b.nom)).map(s=>`<option value="${s.id}" ${s.id===vals.supplierId?'selected':''}>${esc(s.nom)}${s.telephone?' — '+esc(s.telephone):''}</option>`).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" role="dialog" aria-modal="true"><h3>${editing?'Modifier la transaction fournisseur':'Nouvelle transaction fournisseur'}</h3><p class="desc">Enregistrez le montant USD, le taux décimal et le montant FCFA calculé.</p><form id="supplierTransactionForm">
        <div class="field" data-field="supplierId"><label for="st-supplier">Fournisseur</label><select id="st-supplier" ${state.modal.fixedSupplier?'disabled':''}>${options}</select><div class="error"></div></div>
        <div class="field" data-field="date"><label for="st-date">Date</label><input type="date" id="st-date" value="${esc(vals.date)}"><div class="error"></div></div>
        <div class="row-2"><div class="field" data-field="montantUSD"><label for="st-usd">Montant en USD</label><input type="number" id="st-usd" min="0" step="0.01" placeholder="0.00" value="${vals.montantUSD}"><div class="error"></div></div><div class="field" data-field="taux"><label for="st-taux">Taux</label><input type="number" id="st-taux" min="0" step="0.0001" placeholder="Ex : 610,50" value="${vals.taux}"><div class="error"></div></div></div>
        <div class="field"><label>Montant en FCFA</label><input type="text" id="st-fcfa" readonly value="${formatFCFANumber(computeFCFA(vals.montantUSD,vals.taux))}"></div>
        ${editing?'':`<div class="field" data-field="montantPaye"><label for="st-paye">Montant payé <span class="optional-tag">(facultatif)</span></label><input type="number" id="st-paye" min="0" step="0.01" placeholder="0" value="${vals.montantPaye}"><div class="error"></div></div>`}
        <div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer les modifications':'Ajouter la transaction'}</button></div>
      </form></div></div>`;setTimeout(()=>document.getElementById('st-usd')?.focus(),30);return;
    }
    if(state.modal.type==='supplier-payment'){
      const editing=state.modal.paymentId?getSupplierPayment(state.modal.paymentId):null;
      const eligible=aggregateBySupplier();
      if(!eligible.length){root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal"><h3>Aucun fournisseur disponible</h3><p class="desc">Ajoutez d’abord un fournisseur avant d’enregistrer un paiement.</p><div class="modal-actions"><button class="btn btn-primary" data-action="modal-cancel">Fermer</button></div></div></div>`;return;}
      if(!state.modal.supplierId||!eligible.some(g=>g.id===state.modal.supplierId))state.modal.supplierId=eligible[0].id;
      const vals=editing?{supplierId:editing.supplierId,date:editing.date,montant:editing.montant}:{supplierId:state.modal.supplierId,date:todayISO(),montant:''};
      state.modal.supplierId=vals.supplierId;
      const capacity=supplierPaymentCapacity(vals.supplierId,editing?.id||'');
      const remainingAfter=round2(capacity-toNumber(vals.montant));
      const options=eligible.map(g=>`<option value="${g.id}" ${g.id===vals.supplierId?'selected':''}>${esc(g.nom)} — ${esc(supplierAccountBalanceLabel(supplierPaymentCapacity(g.id,editing?.id||'')))}</option>`).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" role="dialog" aria-modal="true"><h3>${editing?'Modifier le mouvement fournisseur':'Ajouter un paiement ou un retrait fournisseur'}</h3><p class="desc">Montant positif : paiement au fournisseur. Montant négatif : retrait.</p><form id="supplierPaymentForm">
        <div class="field" data-field="supplierId"><label for="sp-supplier">Fournisseur</label><select id="sp-supplier" ${state.modal.fixedSupplier?'disabled':''}>${options}</select><div class="error"></div><div class="hint">Situation avant ce mouvement : <strong>${esc(supplierAccountBalanceLabel(capacity))}</strong></div></div>
        <div class="row-2"><div class="field" data-field="montant"><label for="sp-montant">Montant FCFA</label><input type="number" id="sp-montant" step="0.01" placeholder="Ex : 50000 ou -10000" value="${vals.montant}" autofocus><div class="error"></div></div><div class="field"><label for="sp-date">Date</label><input type="date" id="sp-date" value="${esc(vals.date)}"></div></div>
        <div class="field"><label>Type du mouvement</label><input type="text" id="sp-type-preview" readonly value="${toNumber(vals.montant)<0?'Retrait':'Paiement'}"></div>
        <div class="field"><label>Situation du compte après ce mouvement</label><input type="text" id="sp-restant-preview" readonly value="${esc(supplierAccountBalanceLabel(remainingAfter))}"></div>
        <div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer les modifications':'Enregistrer le mouvement'}</button></div>
      </form></div></div>`;setTimeout(()=>document.getElementById('sp-montant')?.focus(),30);return;
    }

    if(state.modal.type==='payment'){
      const editing=state.modal.paymentId?getPayment(state.modal.paymentId):null;
      const eligible=aggregateByClient();
      if(!eligible.length){root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal"><h3>Aucun client disponible</h3><p class="desc">Ajoutez d’abord un client avant d’enregistrer un paiement.</p><div class="modal-actions"><button class="btn btn-primary" data-action="modal-cancel">Fermer</button></div></div></div>`;return;}
      if(!state.modal.clientId || !eligible.some(g=>g.id===state.modal.clientId)) state.modal.clientId=eligible[0].id;
      const vals=editing?{clientId:editing.clientId,date:editing.date,montant:editing.montant}:{clientId:state.modal.clientId,date:todayISO(),montant:''};
      state.modal.clientId=vals.clientId;
      const capacity=paymentCapacity(vals.clientId,editing?.id||'');
      const remainingAfter=round2(capacity-toNumber(vals.montant));
      const clientOptions=eligible.map(g=>`<option value="${g.id}" ${g.id===vals.clientId?'selected':''}>${esc(g.nom)} — ${esc(accountBalanceLabel(paymentCapacity(g.id,editing?.id||'')))}</option>`).join('');
      root.innerHTML=`<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal modal-wide" role="dialog" aria-modal="true"><h3>${editing?'Modifier le mouvement':'Ajouter un paiement ou un retrait'}</h3><p class="desc">Saisissez un montant positif pour un paiement ou un montant négatif pour un retrait. Le type est déterminé automatiquement.</p><form id="paymentForm">
        <div class="field" data-field="clientId"><label for="p-client">Client</label><select id="p-client" ${state.modal.fixedClient?'disabled':''}>${clientOptions}</select><div class="error"></div><div class="hint">Situation avant ce paiement : <strong>${esc(accountBalanceLabel(capacity))}</strong></div></div>
        <div class="row-2"><div class="field" data-field="montant"><label for="p-montant">Montant FCFA</label><input type="number" id="p-montant" step="0.01" placeholder="Ex : 50000 ou -10000" value="${vals.montant}" autofocus><div class="error"></div></div><div class="field"><label for="p-date">Date</label><input type="date" id="p-date" value="${esc(vals.date)}"></div></div>
        <div class="field"><label>Type du mouvement</label><input type="text" id="p-type-preview" readonly value="${toNumber(vals.montant)<0?'Retrait':'Paiement'}"></div>
        <div class="field"><label>Situation du compte après ce mouvement</label><input type="text" id="p-restant-preview" readonly value="${esc(accountBalanceLabel(remainingAfter))}"></div>
        <div class="modal-actions"><button type="button" class="btn btn-ghost" data-action="modal-cancel">Annuler</button><button type="submit" class="btn btn-primary">${editing?'Enregistrer les modifications':'Enregistrer le mouvement'}</button></div></form></div></div>`;
      setTimeout(()=>document.getElementById('p-montant')?.focus(),30);
    }
  }

  /* ============================================================
     7. ROUTAGE & RENDU GLOBAL
     ============================================================ */
  function urlSlug(value){
    return String(value||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim().replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'')||'onglet';
  }
  function currentRouteHash(){
    const routes={dashboard:'tableau-de-bord',new:'nouvelle-transaction',clients:'clients',unpaid:'clients/non-regles','client-cancelled':'clients/swifts-annules',suppliers:'fournisseurs','supplier-unpaid':'fournisseurs/non-regles','supplier-cancelled':'fournisseurs/swifts-annules','swift-cancelled':'swift/swifts-annules','tt-cancelled':'compte-tt/tt-annulees',settings:'parametres'};
    if(state.activeTab==='swift-ibrahim')return 'swift/'+urlSlug(currentSwiftAccount()?.name||'swift');
    if(state.activeTab==='bank')return 'banque/'+urlSlug(currentBankAccount()?.name||'banque');
    if(state.activeTab==='tt')return 'compte-tt/'+urlSlug(currentTTAccount()?.name||'compte-tt');
    return routes[state.activeTab]||urlSlug(state.activeTab);
  }
  function syncUrlFromState(){
    if(state.loading)return;
    const target='#'+currentRouteHash();
    if(window.location.hash!==target)history.pushState(null,'',target);
    const meta=TAB_META[state.activeTab]||TAB_META.dashboard;
    const visibleTitle=state.activeTab==='swift-ibrahim'?(currentSwiftAccount()?.name||'Swift'):state.activeTab==='bank'?(currentBankAccount()?.name||'Banque'):state.activeTab==='tt'?(currentTTAccount()?.name||'Compte TT'):meta.title;
    document.title=visibleTitle+' — '+appSiteName();
  }
  function applyRouteFromHash(){
    const route=decodeURIComponent((window.location.hash||'').replace(/^#/,'')).trim().toLowerCase();
    if(!route)return;
    const staticRoutes={'tableau-de-bord':'dashboard','nouvelle-transaction':'new','clients':'clients','clients/non-regles':'unpaid','clients/swifts-annules':'client-cancelled','fournisseurs':'suppliers','fournisseurs/non-regles':'supplier-unpaid','fournisseurs/swifts-annules':'supplier-cancelled','swift/swifts-annules':'swift-cancelled','compte-tt/tt-annulees':'tt-cancelled','parametres':'settings'};
    if(staticRoutes[route]){state.activeTab=staticRoutes[route];return;}
    const [group,...rest]=route.split('/');const slug=rest.join('/');
    if(group==='swift'){const a=state.swiftAccounts.find(x=>urlSlug(x.name)===slug)||state.swiftAccounts[0];if(a){state.selectedSwiftAccountId=a.id;state.activeTab='swift-ibrahim';state.navGroupsOpen.swift=true;}return;}
    if(group==='banque'){const a=state.bankAccounts.find(x=>urlSlug(x.name)===slug)||state.bankAccounts[0];if(a){state.selectedBankAccountId=a.id;state.activeTab='bank';state.navGroupsOpen.bank=true;}return;}
    if(group==='compte-tt'){const a=state.ttAccounts.find(x=>urlSlug(x.name)===slug)||state.ttAccounts[0];if(a){state.selectedTTAccountId=a.id;state.activeTab='tt';state.navGroupsOpen.tt=true;}return;}
  }

  const TAB_META={dashboard:{title:'Tableau de bord',sub:"Vue d'ensemble des transferts"},new:{title:'Nouvelle transaction',sub:'Créer ou modifier un transfert'},list:{title:'Transactions',sub:'Toutes les transactions enregistrées'},clients:{title:'Clients',sub:'Répertoire, comptes et historiques clients'},payments:{title:'Paiements',sub:'Paiements indépendants des transactions, suivis par client'},unpaid:{title:'Clients non réglés',sub:'Comptes ayant un solde restant'},'client-cancelled':{title:'Swifts annulés',sub:'Transactions annulées des comptes clients'},suppliers:{title:'Fournisseurs',sub:'Répertoire, comptes et historiques fournisseurs'},'supplier-unpaid':{title:'Fournisseurs non réglés',sub:'Comptes fournisseurs ayant un solde restant'},'supplier-cancelled':{title:'Swifts annulés',sub:'Transactions annulées des comptes fournisseurs'},'swift-ibrahim':{title:'Swift',sub:'Suivi des transactions, paiements et soldes Swift'},'swift-cancelled':{title:'Swifts annulés',sub:'Transactions annulées de tous les comptes Swift'},bank:{title:'Banque',sub:'Suivi des opérations bancaires, totaux et états Fait'},tt:{title:'Compte TT',sub:'Suivi des opérations TT avec taux X / Y et états Fait'},'tt-cancelled':{title:'TT annulées',sub:'Transactions annulées de tous les comptes TT'},settings:{title:'Paramètres',sub:'Personnaliser le nom du site et la devise'}};
  function renderSettings(){
    const el=document.getElementById('view-settings');if(!el)return;
    el.innerHTML=`<div class="settings-grid">
      <div class="panel"><div class="panel-head"><h2>Personnalisation générale</h2></div>
        <form id="appSettingsForm" novalidate>
          <div class="field" data-field="siteName"><label for="settings-site-name">Nom du site</label><input id="settings-site-name" maxlength="120" value="${esc(appSiteName())}" placeholder="Nom de l'application"><div class="error"></div><div class="hint">Ce nom sera utilisé dans le menu, les reçus, impressions, PDF et le titre du navigateur.</div></div>
          <div class="field" data-field="currency"><label for="settings-currency">Devise</label><input id="settings-currency" maxlength="20" value="${esc(appCurrency())}" placeholder="Ex : XOF, EUR, USD"><div class="error"></div><div class="hint">La devise choisie sera utilisée dans toute l'interface.</div></div>
          <div class="form-actions"><button type="submit" class="btn btn-primary">Enregistrer les paramètres</button></div>
        </form>
      </div>
      <div class="settings-preview"><div style="font-size:12px;opacity:.72;text-transform:uppercase;letter-spacing:.08em;">Aperçu</div><div class="preview-name">${esc(appSiteName())}</div><div class="preview-currency">125 000 ${esc(appCurrency())}</div><div style="font-size:13px;opacity:.75;">Les changements sont enregistrés dans MySQL.</div></div>
    </div>`;
  }

  function renderAll(){
    renderSwiftNav();renderBankNav();renderTTNav();renderNavGroups();
    document.querySelectorAll('.nav-item[data-tab]').forEach(b=>b.classList.toggle('active',b.dataset.tab===state.activeTab));
    document.querySelectorAll('.view').forEach(v=>v.classList.toggle('active',v.id==='view-'+state.activeTab));
    const meta=TAB_META[state.activeTab]||TAB_META.dashboard;document.getElementById('pageTitle').textContent=state.activeTab==='swift-ibrahim'?(currentSwiftAccount()?.name||'Swift'):state.activeTab==='bank'?(currentBankAccount()?.name||'Banque'):state.activeTab==='tt'?(currentTTAccount()?.name||'Compte TT'):meta.title;document.getElementById('pageSub').textContent=meta.sub;
    syncUrlFromState();
    const unpaidCount=aggregateByClient().filter(g=>g.totalRestant>0.009).length;const badge=document.getElementById('unpaidBadge');if(unpaidCount){badge.style.display='inline-flex';badge.textContent=String(unpaidCount);}else badge.style.display='none';
    const supplierUnpaidCount=aggregateBySupplier().filter(g=>g.totalRestant>0.009).length;const supplierBadge=document.getElementById('supplierUnpaidBadge');if(supplierBadge){if(supplierUnpaidCount){supplierBadge.style.display='inline-flex';supplierBadge.textContent=String(supplierUnpaidCount);}else supplierBadge.style.display='none';}
    if(state.loading){document.getElementById('view-dashboard').innerHTML='<div class="loading-row">Chargement des données...</div>';renderModal();applyAppSettingsToUI();return;}
    renderDashboard();renderNewForm();renderList();renderClients();renderPayments();renderUnpaid();renderClientCancelled();renderByClient();renderSuppliers();renderSupplierUnpaid();renderSupplierCancelled();renderBySupplier();renderSwiftIbrahim();renderSwiftCancelled();renderBank();renderTT();renderTTCancelled();renderSettings();renderModal();applyAppSettingsToUI();
  }

  function setFieldError(formId,fieldName,message){const w=document.querySelector(`#${formId} [data-field="${fieldName}"]`);if(!w)return;w.classList.toggle('has-error',!!message);const e=w.querySelector('.error');if(e)e.textContent=message||'';}
  function clearTxnErrors(){['date','clientId','montantUSD','taux','montantPaye'].forEach(f=>setFieldError('txnForm',f,''));}

  /* ============================================================
     8. ÉVÉNEMENTS
     ============================================================ */
  document.addEventListener('input',e=>{
    if(['f-usd','f-taux','f-date','f-paye'].includes(e.target.id))updateLiveComputedFields();
    if(e.target.id==='swiftCancelledSearch'){const value=e.target.value,caret=e.target.selectionStart;state.swiftCancelledSearch=value;rerenderSearchKeepingFocus(renderSwiftCancelled,'swiftCancelledSearch',value,caret);return;}
    if(e.target.id==='ttCancelledSearch'){const value=e.target.value,caret=e.target.selectionStart;state.ttCancelledSearch=value;rerenderSearchKeepingFocus(renderTTCancelled,'ttCancelledSearch',value,caret);return;}
    if(e.target.id==='p-montant')updatePaymentRemainingPreview();
    if(e.target.id==='sp-montant')updateSupplierPaymentRemainingPreview();
    if(['st-usd','st-taux'].includes(e.target.id))updateSupplierTransactionPreview();
    if(['sw-t-usd','sw-t-taux'].includes(e.target.id)){const usd=document.getElementById('sw-t-usd')?.value,taux=document.getElementById('sw-t-taux')?.value,out=document.getElementById('sw-t-computed');if(out)out.value=formatFCFANumber(computeSwiftUsdTaux(usd,taux));}
    if(['bank-op-usd','bank-op-taux'].includes(e.target.id)){const usd=document.getElementById('bank-op-usd')?.value,taux=document.getElementById('bank-op-taux')?.value,out=document.getElementById('bank-op-computed');if(out)out.value=formatFCFA(round2(toNumber(usd)*toNumber(taux)));}
    if(['tt-op-usd','tt-op-x','tt-op-y'].includes(e.target.id)){const usd=document.getElementById('tt-op-usd')?.value,x=document.getElementById('tt-op-x')?.value,y=document.getElementById('tt-op-y')?.value,rate=document.getElementById('tt-op-rate'),out=document.getElementById('tt-op-computed');if(rate)rate.value=ttRateLabel(x,y);if(out)out.value=formatFCFANumber(round2(toNumber(usd)*ttRate(x,y)));}
  });

  document.addEventListener('change',e=>{
    if(e.target.id==='f-client'){state.formClientId=e.target.value;renderReceiptPreview();}
    else if(e.target.id==='statusFilter'){state.listStatus=e.target.value;renderList();}
    else if(e.target.id==='p-client' && state.modal?.type==='payment'){state.modal.clientId=e.target.value;state.modal.paymentId='';renderModal();}
    else if(e.target.id==='byClientDateFrom'){state.byClientDateFrom=e.target.value;state.clientHistoryPage=1;renderClients();renderByClient();}
    else if(e.target.id==='byClientDateTo'){state.byClientDateTo=e.target.value;state.clientHistoryPage=1;renderClients();renderByClient();}
    else if(e.target.id==='sp-supplier' && state.modal?.type==='supplier-payment'){state.modal.supplierId=e.target.value;state.modal.paymentId='';renderModal();}
    else if(e.target.id==='st-supplier' && state.modal?.type==='supplier-transaction'){state.modal.supplierId=e.target.value;}
    else if(e.target.id==='bySupplierDateFrom'){state.bySupplierDateFrom=e.target.value;state.supplierHistoryPage=1;renderSuppliers();renderBySupplier();}
    else if(e.target.id==='bySupplierDateTo'){state.bySupplierDateTo=e.target.value;state.supplierHistoryPage=1;renderSuppliers();renderBySupplier();}
    else if(e.target.id==='swiftDateFrom'){setSwiftDateFrom(e.target.value);setCurrentSwiftPage(1);renderSwiftIbrahim();}
    else if(e.target.id==='swiftDateTo'){setSwiftDateTo(e.target.value);setCurrentSwiftPage(1);renderSwiftIbrahim();}
    else if(e.target.id==='bankDateFrom'){setBankDateFrom(e.target.value);setCurrentBankPage(1);renderBank();}
    else if(e.target.id==='bankDateTo'){setBankDateTo(e.target.value);setCurrentBankPage(1);renderBank();}
    else if(e.target.id==='bankDashboardDate'){setBankDashboardDate(e.target.value);renderBank();}
    else if(e.target.id==='ttDateFrom'){setTTDateFrom(e.target.value);setCurrentTTPage(1);renderTT();}
    else if(e.target.id==='ttDateTo'){setTTDateTo(e.target.value);setCurrentTTPage(1);renderTT();}
    else if(e.target.id==='ttDashboardDate'){setTTDashboardDate(e.target.value);renderTT();}
  });

  document.addEventListener('keyup',e=>{
    const rerenderInput=(id,setter,renderFn)=>{if(e.target.id!==id)return false;setter(e.target.value);renderFn();const i=document.getElementById(id);if(i){i.focus();i.selectionStart=i.selectionEnd=i.value.length;}return true;};
    if(rerenderInput('searchInput',v=>state.listSearch=v,renderList))return;
    if(rerenderInput('paymentSearch',v=>state.paymentSearch=v,renderPayments))return;
    if(rerenderInput('unpaidSearch',v=>state.unpaidSearch=v,renderUnpaid))return;
    if(rerenderInput('clientCancelledSearch',v=>state.clientCancelledSearch=v,renderClientCancelled))return;
    if(rerenderInput('clientListFilter',v=>{state.clientFilter=v;state.clientDirectoryPage=1;},()=>{renderClients();renderByClient();}))return;
    if(rerenderInput('byClientClientSearch',v=>state.byClientClientSearch=v,()=>{renderClients();renderByClient();}))return;
    if(rerenderInput('supplierListFilter',v=>{state.supplierFilter=v;state.supplierDirectoryPage=1;},()=>{renderSuppliers();renderBySupplier();}))return;
    if(rerenderInput('supplierUnpaidSearch',v=>state.supplierUnpaidSearch=v,renderSupplierUnpaid))return;
    if(rerenderInput('supplierCancelledSearch',v=>state.supplierCancelledSearch=v,renderSupplierCancelled))return;
    if(rerenderInput('bySupplierSearch',v=>state.bySupplierSearch=v,()=>{renderSuppliers();renderBySupplier();}))return;
    if(e.key==='Escape'&&state.modal){state.modal=null;renderAll();}
  });

  document.addEventListener('submit',async e=>{
    if(e.target.id==='appSettingsForm'){
      e.preventDefault();
      const siteName=normalizeName(document.getElementById('settings-site-name')?.value||'');
      const currency=String(document.getElementById('settings-currency')?.value||'').trim().toUpperCase();
      setFieldError('appSettingsForm','siteName',siteName?'':'Le nom du site est obligatoire.');
      setFieldError('appSettingsForm','currency',currency?'':'La devise est obligatoire.');
      if(!siteName||!currency){showToast('Veuillez compléter les paramètres.','error');return;}
      state.appSettings={siteName:siteName.slice(0,120),currency:currency.slice(0,20)};
      const ok=await persist();if(ok)showToast('Paramètres enregistrés.');renderAll();return;
    }
    if(e.target.id==='txnForm'){
      e.preventDefault();clearTxnErrors();const data=currentFormValues(),res=validateTransactionInput(data);
      if(!res.valid){Object.entries(res.errors).forEach(([k,v])=>setFieldError('txnForm',k,v));showToast('Veuillez corriger les champs signalés.','error');return;}
      const wasEditing=!!state.editingId;const result=upsertTransaction(data,state.editingId);
      if(result==='paid_exceeds_total'){showToast('Le nouveau total FCFA ne peut pas être inférieur aux paiements déjà enregistrés.','error');return;}
      if(!wasEditing && toNumber(data.montantPaye)>0){
        const payRes=addPayment({clientId:data.clientId,date:data.date,montant:toNumber(data.montantPaye)});
        if(!payRes.ok){showToast(payRes.message||"Impossible d'enregistrer le montant payé.",'error');return;}
      }
      state.editingId=null;if(!wasEditing)state.formClientId=data.clientId;await persist();showToast(wasEditing?'Transaction modifiée avec succès.':'Transaction ajoutée avec succès.');if(wasEditing)state.activeTab='clients';renderAll();return;
    }
    if(e.target.id==='clientBulkForm'){
      e.preventDefault();
      const rows=[...document.querySelectorAll('#clientBulkRows [data-client-bulk-row]')];
      const parsed=rows.map(row=>({nom:row.querySelector('.cb-nom')?.value||'',telephone:row.querySelector('.cb-tel')?.value||'',email:row.querySelector('.cb-email')?.value||'',adresse:row.querySelector('.cb-adresse')?.value||''})).filter(x=>normalizeName(x.nom));
      if(!parsed.length){showToast('Ajoutez au moins un client.','error');return;}
      const batchNames=new Set();
      for(const data of parsed){
        const key=clientKey(data.nom);
        if(batchNames.has(key)||state.clients.some(c=>clientKey(c.nom)===key)){showToast(`Le client "${normalizeName(data.nom)}" existe déjà ou est répété dans la liste.`,'error');return;}
        batchNames.add(key);
      }
      const created=[];
      for(const data of parsed){const res=createClient(data);if(!res.ok){showToast(res.message,'error');return;}created.push(res.client);}
      state.modal=null;await persist();showToast(`${created.length} client${created.length>1?'s':''} ajouté${created.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='supplierBulkForm'){
      e.preventDefault();
      const rows=[...document.querySelectorAll('#supplierBulkRows [data-supplier-bulk-row]')];
      const parsed=rows.map(row=>({nom:row.querySelector('.sb-nom')?.value||'',telephone:row.querySelector('.sb-tel')?.value||'',email:row.querySelector('.sb-email')?.value||'',adresse:row.querySelector('.sb-adresse')?.value||''})).filter(x=>normalizeName(x.nom));
      if(!parsed.length){showToast('Ajoutez au moins un fournisseur.','error');return;}
      const batchNames=new Set();
      for(const data of parsed){
        const key=clientKey(data.nom);
        if(batchNames.has(key)||state.suppliers.some(s=>clientKey(s.nom)===key)){showToast(`Le fournisseur "${normalizeName(data.nom)}" existe déjà ou est répété dans la liste.`,'error');return;}
        batchNames.add(key);
      }
      const created=[];
      for(const data of parsed){const res=createSupplier(data);if(!res.ok){showToast(res.message,'error');return;}created.push(res.supplier);}
      state.modal=null;await persist();showToast(`${created.length} fournisseur${created.length>1?'s':''} ajouté${created.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='clientTransactionBulkForm'){
      e.preventDefault();
      const fixedClientId=state.modal?.clientId||'';
      const rows=[...document.querySelectorAll('#clientTransactionBulkRows [data-client-tx-bulk-row]')];
      const parsed=rows.map(row=>({date:row.querySelector('.ctb-date')?.value||todayISO(),clientId:fixedClientId||row.querySelector('.ctb-client')?.value||'',montantUSD:row.querySelector('.ctb-usd')?.value||'',taux:row.querySelector('.ctb-taux')?.value||'',montantPaye:row.querySelector('.ctb-paye')?.value||''})).filter(x=>x.montantUSD!==''||x.taux!==''||x.montantPaye!=='');
      if(!parsed.length){showToast('Ajoutez au moins une transaction complète.','error');return;}
      for(let i=0;i<parsed.length;i++){const check=validateTransactionInput(parsed[i]);if(!check.valid){showToast(`Ligne ${i+1} : ${Object.values(check.errors)[0]}`,'error');return;}}
      for(const data of parsed){upsertTransaction(data,'');if(toNumber(data.montantPaye)>0){const payRes=addPayment({clientId:data.clientId,date:data.date,montant:toNumber(data.montantPaye)});if(!payRes.ok){showToast(payRes.message,'error');return;}}}
      state.modal=null;await persist();showToast(`${parsed.length} transaction${parsed.length>1?'s':''} client ajoutée${parsed.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='supplierTransactionBulkForm'){
      e.preventDefault();
      const fixedSupplierId=state.modal?.supplierId||'';
      const rows=[...document.querySelectorAll('#supplierTransactionBulkRows [data-supplier-tx-bulk-row]')];
      const parsed=rows.map(row=>({date:row.querySelector('.stb-date')?.value||todayISO(),supplierId:fixedSupplierId||row.querySelector('.stb-supplier')?.value||'',montantUSD:row.querySelector('.stb-usd')?.value||'',taux:row.querySelector('.stb-taux')?.value||'',montantPaye:row.querySelector('.stb-paye')?.value||''})).filter(x=>x.montantUSD!==''||x.taux!==''||x.montantPaye!=='');
      if(!parsed.length){showToast('Ajoutez au moins une transaction complète.','error');return;}
      for(let i=0;i<parsed.length;i++){const check=validateSupplierTransactionInput(parsed[i]);if(!check.valid){showToast(`Ligne ${i+1} : ${Object.values(check.errors)[0]}`,'error');return;}}
      for(const data of parsed){upsertSupplierTransaction(data,'');if(toNumber(data.montantPaye)>0){const payRes=addSupplierPayment({supplierId:data.supplierId,date:data.date,montant:toNumber(data.montantPaye)});if(!payRes.ok){showToast(payRes.message,'error');return;}}}
      state.modal=null;await persist();showToast(`${parsed.length} transaction${parsed.length>1?'s':''} fournisseur ajoutée${parsed.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='clientForm'){
      e.preventDefault();
      const data={nom:document.getElementById('c-nom').value,telephone:document.getElementById('c-tel').value,email:document.getElementById('c-email').value,adresse:document.getElementById('c-adresse').value};
      const editingClientId=state.modal?.type==='client'?(state.modal.clientId||''):'';
      const res=editingClientId?updateClient(editingClientId,data):createClient(data);
      if(!res.ok){setFieldError('clientForm','client-nom',res.message);return;}
      if(!editingClientId)state.formClientId=res.client.id;
      state.modal=null;await persist();showToast(editingClientId?'Client modifié avec succès.':'Client ajouté avec succès.');renderAll();return;
    }
    if(e.target.id==='paymentForm'){
      e.preventDefault();
      const paymentId=state.modal?.paymentId||'';
      const data={clientId:state.modal?.clientId||document.getElementById('p-client')?.value,montant:document.getElementById('p-montant').value,date:document.getElementById('p-date').value};
      const res=paymentId?updatePayment(paymentId,data):addPayment(data);
      if(!res.ok){setFieldError('paymentForm','montant',res.message);return;}state.modal=null;await persist();showToast(paymentId?'Mouvement modifié avec succès.':(toNumber(data.montant)<0?'Retrait enregistré dans le journal.':'Paiement enregistré dans le journal.'));renderAll();return;
    }
    if(e.target.id==='swiftAccountForm'){
      e.preventDefault();const name=document.getElementById('sw-account-name').value,accountId=state.modal?.accountId||'';
      const res=accountId?renameSwiftAccount(accountId,name):createSwiftAccount(name);
      if(!res.ok){setFieldError('swiftAccountForm','name',res.message);return;}
      state.modal=null;await persist();showToast(accountId?'Nom de l’onglet modifié.':'Nouvel onglet Swift créé.');renderAll();return;
    }
    if(e.target.id==='swiftSettingsForm'){
      e.preventDefault();const adjustment=toNumber(document.getElementById('sw-adjustment').value);
      if(adjustment<0){setFieldError('swiftSettingsForm','adjustment','Le paramètre ne peut pas être négatif.');return;}
      const account=currentSwiftAccount();if(account){account.adjustment=adjustment;account.updatedAt=new Date().toISOString();}state.modal=null;await persist();showToast('Paramètre Swift enregistré.');renderAll();return;
    }
    if(e.target.id==='swiftTransactionForm'){
      e.preventDefault();const data={date:document.getElementById('sw-t-date').value,nom:document.getElementById('sw-t-name')?.value||'',usd:document.getElementById('sw-t-usd').value,taux:document.getElementById('sw-t-taux').value};
      const id=state.modal?.operationId||'';const res=id?updateSwiftOperation(id,data):addSwiftTransaction(data);
      if(!res.ok){setFieldError('swiftTransactionForm',res.message.includes('taux')?'taux':'usd',res.message);return;}
      if(!id)setSwiftPageToLast();state.modal=null;await persist();showToast(id?'Transaction Swift modifiée.':'Transaction Swift ajoutée.');renderAll();return;
    }
    if(e.target.id==='swiftPaymentForm'){
      e.preventDefault();const data={date:document.getElementById('sw-p-date').value,nom:document.getElementById('sw-p-name')?.value||'',montantPaye:document.getElementById('sw-p-montant').value};
      const id=state.modal?.operationId||'';const res=id?updateSwiftOperation(id,data):addSwiftPayment(data);
      if(!res.ok){setFieldError('swiftPaymentForm','montantPaye',res.message);return;}
      if(!id)setSwiftPageToLast();state.modal=null;await persist();showToast(id?'Paiement Swift modifié.':'Paiement Swift ajouté.');renderAll();return;
    }
    if(e.target.id==='swiftBulkForm'){
      e.preventDefault();const rows=[...document.querySelectorAll('#swiftBulkRows [data-bulk-row]')];const parsed=[];
      for(const row of rows){const date=row.querySelector('.sw-bulk-date')?.value||todayISO(),nom=row.querySelector('.sw-bulk-name')?.value||'',usd=row.querySelector('.sw-bulk-usd')?.value||'',taux=row.querySelector('.sw-bulk-taux')?.value||'';if(!usd&&!taux)continue;parsed.push({date,nom,usd,taux});}
      if(!parsed.length){showToast('Ajoutez au moins une transaction complète.','error');return;}
      for(const data of parsed){const check=addSwiftTransaction(data);if(!check.ok){showToast(check.message,'error');return;}}
      setSwiftPageToLast();state.modal=null;await persist();showToast(`${parsed.length} transaction${parsed.length>1?'s':''} Swift ajoutée${parsed.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='bankAccountForm'){
      e.preventDefault();const name=document.getElementById('bank-account-name')?.value||'',id=state.modal?.accountId||'';const res=id?renameBankAccount(id,name):createBankAccount(name);if(!res.ok){setFieldError('bankAccountForm','name',res.message);return;}state.modal=null;await persist();showToast(id?'Banque renommée.':'Nouvelle banque créée.');renderAll();return;
    }
    if(e.target.id==='bankOperationForm'){
      e.preventDefault();const data={date:document.getElementById('bank-op-date')?.value||todayISO(),nom:document.getElementById('bank-op-name')?.value||'',usd:document.getElementById('bank-op-usd')?.value||'',taux:document.getElementById('bank-op-taux')?.value||''},id=state.modal?.operationId||'';const res=id?updateBankOperation(id,data):addBankOperation(data);if(!res.ok){showToast(res.message,'error');return;}if(!id)setCurrentBankPage(Math.max(1,Math.ceil(filteredBankLedger().length/10)));state.modal=null;await persist();showToast(id?'Transaction Banque modifiée.':'Transaction Banque ajoutée.');renderAll();return;
    }
    if(e.target.id==='bankBulkForm'){
      e.preventDefault();const rows=[...document.querySelectorAll('#bankBulkRows [data-bank-bulk-row]')],parsed=[];for(const row of rows){const date=row.querySelector('.bank-bulk-date')?.value||todayISO(),nom=row.querySelector('.bank-bulk-name')?.value||'',usd=row.querySelector('.bank-bulk-usd')?.value||'',taux=row.querySelector('.bank-bulk-taux')?.value||'';if(!usd&&!taux)continue;parsed.push({date,nom,usd,taux});}if(!parsed.length){showToast('Ajoutez au moins une transaction complète.','error');return;}for(const data of parsed){const r=addBankOperation(data);if(!r.ok){showToast(r.message,'error');return;}}setCurrentBankPage(Math.max(1,Math.ceil(filteredBankLedger().length/10)));state.modal=null;await persist();showToast(`${parsed.length} transaction${parsed.length>1?'s':''} Banque ajoutée${parsed.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='ttAccountForm'){
      e.preventDefault();const name=document.getElementById('tt-account-name')?.value||'',id=state.modal?.accountId||'';const res=id?renameTTAccount(id,name):createTTAccount(name);if(!res.ok){setFieldError('ttAccountForm','name',res.message);return;}state.modal=null;await persist();showToast(id?'Compte TT renommé.':'Nouveau Compte TT créé.');renderAll();return;
    }
    if(e.target.id==='ttOperationForm'){
      e.preventDefault();const data={date:document.getElementById('tt-op-date')?.value||todayISO(),nom:document.getElementById('tt-op-name')?.value||'',usd:document.getElementById('tt-op-usd')?.value||'',tauxX:document.getElementById('tt-op-x')?.value||'',tauxY:document.getElementById('tt-op-y')?.value||''},id=state.modal?.operationId||'';const res=id?updateTTOperation(id,data):addTTOperation(data);if(!res.ok){showToast(res.message,'error');return;}if(!id)setCurrentTTPage(Math.max(1,Math.ceil(filteredTTLedger().length/10)));state.modal=null;await persist();showToast(id?'Transaction Compte TT modifiée.':'Transaction Compte TT ajoutée.');renderAll();return;
    }
    if(e.target.id==='ttBulkForm'){
      e.preventDefault();const rows=[...document.querySelectorAll('#ttBulkRows [data-tt-bulk-row]')],parsed=[];for(const row of rows){const date=row.querySelector('.tt-bulk-date')?.value||todayISO(),nom=row.querySelector('.tt-bulk-name')?.value||'',usd=row.querySelector('.tt-bulk-usd')?.value||'',tauxX=row.querySelector('.tt-bulk-x')?.value||'',tauxY=row.querySelector('.tt-bulk-y')?.value||'';if(!usd&&!tauxX&&!tauxY)continue;parsed.push({date,nom,usd,tauxX,tauxY});}if(!parsed.length){showToast('Ajoutez au moins une transaction complète.','error');return;}for(const data of parsed){const r=addTTOperation(data);if(!r.ok){showToast(r.message,'error');return;}}setCurrentTTPage(Math.max(1,Math.ceil(filteredTTLedger().length/10)));state.modal=null;await persist();showToast(`${parsed.length} transaction${parsed.length>1?'s':''} Compte TT ajoutée${parsed.length>1?'s':''}.`);renderAll();return;
    }
    if(e.target.id==='supplierForm'){
      e.preventDefault();
      const data={nom:document.getElementById('s-nom').value,telephone:document.getElementById('s-tel').value,email:document.getElementById('s-email').value,adresse:document.getElementById('s-adresse').value};
      const editingId=state.modal?.type==='supplier'?(state.modal.supplierId||''):'';
      const res=editingId?updateSupplier(editingId,data):createSupplier(data);
      if(!res.ok){setFieldError('supplierForm','supplier-nom',res.message);return;}
      state.modal=null;await persist();showToast(editingId?'Fournisseur modifié avec succès.':'Fournisseur ajouté avec succès.');renderAll();return;
    }
    if(e.target.id==='supplierTransactionForm'){
      e.preventDefault();
      const transactionId=state.modal?.transactionId||'';
      const data={supplierId:state.modal?.supplierId||document.getElementById('st-supplier')?.value,date:document.getElementById('st-date').value,montantUSD:document.getElementById('st-usd').value,taux:document.getElementById('st-taux').value,montantPaye:document.getElementById('st-paye')?.value||''};
      const check=validateSupplierTransactionInput(data);
      if(!check.valid){Object.entries(check.errors).forEach(([k,v])=>setFieldError('supplierTransactionForm',k,v));showToast('Veuillez corriger les champs signalés.','error');return;}
      const ok=upsertSupplierTransaction(data,transactionId);if(!ok){showToast('Impossible d’enregistrer la transaction fournisseur.','error');return;}
      if(!transactionId && toNumber(data.montantPaye)>0){const payRes=addSupplierPayment({supplierId:data.supplierId,date:data.date,montant:toNumber(data.montantPaye)});if(!payRes.ok){showToast(payRes.message,'error');return;}}
      state.modal=null;await persist();showToast(transactionId?'Transaction fournisseur modifiée.':'Transaction fournisseur ajoutée.');renderAll();return;
    }
    if(e.target.id==='supplierPaymentForm'){
      e.preventDefault();
      const paymentId=state.modal?.paymentId||'';
      const data={supplierId:state.modal?.supplierId||document.getElementById('sp-supplier')?.value,montant:document.getElementById('sp-montant').value,date:document.getElementById('sp-date').value};
      const res=paymentId?updateSupplierPayment(paymentId,data):addSupplierPayment(data);
      if(!res.ok){setFieldError('supplierPaymentForm','montant',res.message);return;}
      state.modal=null;await persist();showToast(paymentId?'Mouvement fournisseur modifié.':(toNumber(data.montant)<0?'Retrait fournisseur enregistré.':'Paiement fournisseur enregistré.'));renderAll();return;
    }
  });

  document.addEventListener('click',async e=>{
    const nav=e.target.closest('.nav-item[data-tab]');if(nav){state.activeTab=nav.dataset.tab;if(['clients','unpaid','client-cancelled'].includes(state.activeTab))state.navGroupsOpen.clients=true;if(['suppliers','supplier-unpaid','supplier-cancelled'].includes(state.activeTab))state.navGroupsOpen.suppliers=true;if(['swift-ibrahim','swift-cancelled'].includes(state.activeTab))state.navGroupsOpen.swift=true;if(['tt','tt-cancelled'].includes(state.activeTab))state.navGroupsOpen.tt=true;renderAll();return;}
    const a=e.target.closest('[data-action]');if(!a)return;const action=a.dataset.action,id=a.dataset.id,key=a.dataset.key,paymentId=a.dataset.paymentId;
    if(action==='toggle-nav-group'){const g=a.dataset.group;if(g&&Object.prototype.hasOwnProperty.call(state.navGroupsOpen,g)){state.navGroupsOpen[g]=!state.navGroupsOpen[g];renderNavGroups();}return;}
    else if(action==='open-swift-cancelled-account'){const accountId=a.dataset.accountId||'';if(state.swiftAccounts.some(x=>x.id===accountId)){state.selectedSwiftAccountId=accountId;state.activeTab='swift-ibrahim';state.navGroupsOpen.swift=true;renderAll();}}
    else if(action==='restore-swift-cancelled'){const accountId=a.dataset.accountId||'';if(restoreSwiftCancelled(accountId,id)){await persist();showToast('Transaction Swift réactivée.');renderAll();}}
    else if(action==='open-tt-cancelled-account'){const accountId=a.dataset.accountId||'';if(state.ttAccounts.some(x=>x.id===accountId)){state.selectedTTAccountId=accountId;state.activeTab='tt';state.navGroupsOpen.tt=true;renderAll();}}
    else if(action==='restore-tt-cancelled'){const accountId=a.dataset.accountId||'';if(restoreTTCancelled(accountId,id)){await persist();showToast('Transaction TT réactivée.');renderAll();}}
    else if(action==='new-bank-account'){state.modal={type:'bank-account',accountId:''};renderAll();}
    else if(action==='rename-bank-account'){const account=currentBankAccount();if(account){state.modal={type:'bank-account',accountId:account.id};renderAll();}}
    else if(action==='select-bank-account'){state.selectedBankAccountId=key;state.activeTab='bank';state.navGroupsOpen.bank=true;renderAll();}
    else if(action==='new-bank-operation'){state.modal={type:'bank-operation',operationId:''};renderAll();}
    else if(action==='edit-bank-operation'){state.modal={type:'bank-operation',operationId:id};renderAll();}
    else if(action==='bulk-bank-operations'){state.modal={type:'bank-bulk',rows:3};renderAll();}
    else if(action==='bank-page'){setCurrentBankPage(Number(a.dataset.page)||1);renderBank();}
    else if(action==='sort-bank-date'){setBankSortOrder(a.dataset.order);setCurrentBankPage(1);renderBank();}
    else if(action==='clear-bank-dates'){setBankDateFrom('');setBankDateTo('');setCurrentBankPage(1);renderBank();}
    else if(action==='clear-bank-dashboard-date'){setBankDashboardDate('');renderBank();}
    else if(action==='toggle-bank-done'){if(toggleBankDone(id)){await persist();renderAll();}}
    else if(action==='toggle-bank-cancel'){const op=getBankOperation(id);if(op&&toggleBankCancellation(id)){await persist();showToast(op.annulee?'Transaction Banque annulée.':'Transaction Banque réactivée.');renderAll();}}
    else if(action==='add-bank-bulk-row'){const root=document.getElementById('bankBulkRows');if(root)root.insertAdjacentHTML('beforeend',`<div class="bulk-grid" data-bank-bulk-row><div class="field"><label>Date</label><input type="date" class="bank-bulk-date" value="${todayISO()}"></div><div class="field"><label>Nom</label><input class="bank-bulk-name" maxlength="120" placeholder="Facultatif"></div><div class="field"><label>USD</label><input type="number" class="bank-bulk-usd" min="0" step="0.01" placeholder="0.00"></div><div class="field"><label>Taux</label><input type="number" class="bank-bulk-taux" min="0" step="0.0001" placeholder="0.0000"></div><button type="button" class="icon-btn del bulk-remove" data-action="remove-bank-bulk-row">${iconTrash()}</button></div>`);}
    else if(action==='remove-bank-bulk-row'){const rows=document.querySelectorAll('#bankBulkRows [data-bank-bulk-row]');if(rows.length>1)a.closest('[data-bank-bulk-row]')?.remove();}
    else if(action==='new-tt-account'){state.modal={type:'tt-account',accountId:''};renderAll();}
    else if(action==='rename-tt-account'){const account=currentTTAccount();if(account){state.modal={type:'tt-account',accountId:account.id};renderAll();}}
    else if(action==='select-tt-account'){state.selectedTTAccountId=key;state.activeTab='tt';state.navGroupsOpen.tt=true;renderAll();}
    else if(action==='new-tt-operation'){state.modal={type:'tt-operation',operationId:''};renderAll();}
    else if(action==='edit-tt-operation'){state.modal={type:'tt-operation',operationId:id};renderAll();}
    else if(action==='bulk-tt-operations'){state.modal={type:'tt-bulk',rows:3};renderAll();}
    else if(action==='tt-page'){setCurrentTTPage(Number(a.dataset.page)||1);renderTT();}
    else if(action==='sort-tt-date'){setTTSortOrder(a.dataset.order);setCurrentTTPage(1);renderTT();}
    else if(action==='clear-tt-dates'){setTTDateFrom('');setTTDateTo('');setCurrentTTPage(1);renderTT();}
    else if(action==='clear-tt-dashboard-date'){setTTDashboardDate('');renderTT();}
    else if(action==='toggle-tt-done'){if(toggleTTDone(id)){await persist();renderAll();}}
    else if(action==='toggle-tt-cancel'){const op=getTTOperation(id);if(op&&toggleTTCancellation(id)){await persist();showToast(op.annulee?'Transaction Compte TT annulée.':'Transaction Compte TT réactivée.');renderAll();}}
    else if(action==='add-tt-bulk-row'){const root=document.getElementById('ttBulkRows');if(root)root.insertAdjacentHTML('beforeend',`<div class="bulk-grid" data-tt-bulk-row><div class="field"><label>Date</label><input type="date" class="tt-bulk-date" value="${todayISO()}"></div><div class="field"><label>Nom</label><input class="tt-bulk-name" maxlength="120" placeholder="Facultatif"></div><div class="field"><label>USD</label><input type="number" class="tt-bulk-usd" min="0" step="0.01" placeholder="0.00"></div><div class="field"><label>X</label><input type="number" class="tt-bulk-x" min="0" step="0.0001" placeholder="X"></div><div class="field"><label>Y</label><input type="number" class="tt-bulk-y" min="0" step="0.0001" placeholder="Y"></div><button type="button" class="icon-btn del bulk-remove" data-action="remove-tt-bulk-row">${iconTrash()}</button></div>`);}
    else if(action==='remove-tt-bulk-row'){const rows=document.querySelectorAll('#ttBulkRows [data-tt-bulk-row]');if(rows.length>1)a.closest('[data-tt-bulk-row]')?.remove();}
    else if(action==='goto-new'){state.activeTab='new';state.editingId=null;renderAll();}
    else if(action==='goto-unpaid'){state.activeTab='unpaid';state.navGroupsOpen.clients=true;renderAll();}
    else if(action==='goto-supplier-unpaid'){state.activeTab='supplier-unpaid';state.navGroupsOpen.suppliers=true;renderAll();}
    else if(action==='new-swift-account'){state.modal={type:'swift-account',accountId:''};renderAll();}
    else if(action==='rename-swift-account'){const account=currentSwiftAccount();if(account){state.modal={type:'swift-account',accountId:account.id};renderAll();}}
    else if(action==='select-swift-account'){state.selectedSwiftAccountId=key;state.activeTab='swift-ibrahim';state.navGroupsOpen.swift=true;renderAll();}
    else if(action==='swift-page'){setCurrentSwiftPage(Number(a.dataset.page)||1);renderSwiftIbrahim();}
    else if(action==='sort-swift-date'){setSwiftSortOrder(a.dataset.order);setCurrentSwiftPage(1);renderSwiftIbrahim();}
    else if(action==='clear-swift-dates'){setSwiftDateFrom('');setSwiftDateTo('');setCurrentSwiftPage(1);renderSwiftIbrahim();}
    else if(action==='toggle-swift-transaction-cancel'){const op=getSwiftOperation(id);if(op&&toggleSwiftTransactionCancellation(id)){await persist();showToast(op.annulee?'Transaction Swift annulée.':'Transaction Swift réactivée.');renderAll();}}
    else if(action==='new-swift-transaction'){state.modal={type:'swift-transaction',operationId:''};renderAll();}
    else if(action==='new-swift-payment'){state.modal={type:'swift-payment',operationId:''};renderAll();}
    else if(action==='bulk-swift-transactions'){state.modal={type:'swift-bulk',rows:3};renderAll();}
    else if(action==='swift-settings'){state.modal={type:'swift-settings'};renderAll();}
    else if(action==='edit-swift'){const op=getSwiftOperation(id);if(op){state.modal={type:op.type==='transaction'?'swift-transaction':'swift-payment',operationId:id};renderAll();}}
    else if(action==='delete-swift'){const op=getSwiftOperation(id);if(!op)return;state.modal={type:'confirm',title:'Supprimer ce mouvement Swift ?',message:`Le mouvement du ${formatDateFR(op.date)} sera supprimé et les cumuls seront recalculés.`,confirmLabel:'Supprimer',onConfirm:async()=>{deleteSwiftOperation(id);await persist();showToast('Mouvement Swift supprimé.');}};renderAll();}
    else if(action==='add-swift-bulk-row'){const root=document.getElementById('swiftBulkRows');if(root){const d=document.createElement('div');d.className='bulk-grid';d.dataset.bulkRow='';d.innerHTML=`<div class="field"><label>Date</label><input type="date" class="sw-bulk-date" value="${todayISO()}"></div><div class="field"><label>Nom</label><input class="sw-bulk-name" maxlength="120" placeholder="Facultatif"></div><div class="field"><label>USD</label><input type="number" class="sw-bulk-usd" min="0" step="0.01" placeholder="0.00"></div><div class="field"><label>Taux</label><input type="number" class="sw-bulk-taux" min="0" step="0.0001" placeholder="0.0000"></div><button type="button" class="icon-btn del bulk-remove" data-action="remove-swift-bulk-row" title="Retirer cette ligne">${iconTrash()}</button>`;root.appendChild(d);}}
    else if(action==='remove-swift-bulk-row'){const rows=document.querySelectorAll('#swiftBulkRows [data-bulk-row]');if(rows.length>1)a.closest('[data-bulk-row]')?.remove();}

    else if(action==='bulk-clients'){state.modal={type:'client-bulk',rows:3};renderAll();}
    else if(action==='bulk-suppliers'){state.modal={type:'supplier-bulk',rows:3};renderAll();}
    else if(action==='bulk-client-transactions'){state.modal={type:'client-transaction-bulk',clientId:key||'',rows:3};renderAll();}
    else if(action==='bulk-supplier-transactions'){state.modal={type:'supplier-transaction-bulk',supplierId:key||'',rows:3};renderAll();}
    else if(action==='add-client-bulk-row'){document.getElementById('clientBulkRows')?.insertAdjacentHTML('beforeend',clientBulkRowHTML());}
    else if(action==='remove-client-bulk-row'){const rows=document.querySelectorAll('#clientBulkRows [data-client-bulk-row]');if(rows.length>1)a.closest('[data-client-bulk-row]')?.remove();}
    else if(action==='add-supplier-bulk-row'){document.getElementById('supplierBulkRows')?.insertAdjacentHTML('beforeend',supplierBulkRowHTML());}
    else if(action==='remove-supplier-bulk-row'){const rows=document.querySelectorAll('#supplierBulkRows [data-supplier-bulk-row]');if(rows.length>1)a.closest('[data-supplier-bulk-row]')?.remove();}
    else if(action==='add-client-tx-bulk-row'){document.getElementById('clientTransactionBulkRows')?.insertAdjacentHTML('beforeend',clientTransactionBulkRowHTML(state.modal?.clientId||''));}
    else if(action==='remove-client-tx-bulk-row'){const rows=document.querySelectorAll('#clientTransactionBulkRows [data-client-tx-bulk-row]');if(rows.length>1)a.closest('[data-client-tx-bulk-row]')?.remove();}
    else if(action==='add-supplier-tx-bulk-row'){document.getElementById('supplierTransactionBulkRows')?.insertAdjacentHTML('beforeend',supplierTransactionBulkRowHTML(state.modal?.supplierId||''));}
    else if(action==='remove-supplier-tx-bulk-row'){const rows=document.querySelectorAll('#supplierTransactionBulkRows [data-supplier-tx-bulk-row]');if(rows.length>1)a.closest('[data-supplier-tx-bulk-row]')?.remove();}
    else if(action==='print-view'){printCurrentView(a.dataset.view);}
    else if(action==='print-receipt'){printReceiptPreview();}
    else if(action==='pdf-view'){downloadCurrentViewPdf(a.dataset.view);}
    else if(action==='new-client'){state.modal={type:'client',clientId:''};renderAll();}
    else if(action==='edit-client'){const c=getClient(key);if(c){state.modal={type:'client',clientId:key};renderAll();}}
    else if(action==='new-supplier'){state.modal={type:'supplier',supplierId:''};renderAll();}
    else if(action==='edit-supplier'){const s=getSupplier(key);if(s){state.modal={type:'supplier',supplierId:key};renderAll();}}
    else if(action==='supplier-transaction'){openSupplierTransactionModal({supplierId:key,fixedSupplier:!!key});}
    else if(action==='edit-supplier-transaction'){openSupplierTransactionModal({transactionId:id});}
    else if(action==='pay-supplier'){openSupplierPaymentModal({supplierId:key,fixedSupplier:true});}
    else if(action==='edit-supplier-payment'){openSupplierPaymentModal({paymentId});}
    else if(action==='new-payment'){openPaymentModal();}
    else if(action==='pay-client'){openPaymentModal({clientId:key,fixedClient:true});}
    else if(action==='edit-payment'){openPaymentModal({paymentId});}
    else if(action==='clear-form'){state.editingId=null;state.formClientId='';renderAll();}
    else if(action==='cancel-edit'){state.editingId=null;renderAll();}
    else if(action==='toggle-transaction-cancel'){const t=getTransaction(id);if(t&&toggleTransactionCancellation(id)){await persist();showToast(t.annulee?'Transaction annulée.':'Transaction réactivée.');renderAll();}}
    else if(action==='toggle-supplier-transaction-cancel'){const t=getSupplierTransaction(id);if(t&&toggleSupplierTransactionCancellation(id)){await persist();showToast(t.annulee?'Transaction fournisseur annulée.':'Transaction fournisseur réactivée.');renderAll();}}
    else if(action==='edit'){state.editingId=id;state.activeTab='new';renderAll();window.scrollTo({top:0,behavior:'smooth'});}
    else if(action==='client-directory-page'){state.clientDirectoryPage=Math.max(1,Number(a.dataset.page)||1);renderClients();renderByClient();}
    else if(action==='client-history-page'){state.clientHistoryPage=Math.max(1,Number(a.dataset.page)||1);renderClients();renderByClient();setTimeout(()=>document.querySelector('.client-history-panel')?.scrollIntoView({behavior:'smooth',block:'start'}),0);}
    else if(action==='supplier-directory-page'){state.supplierDirectoryPage=Math.max(1,Number(a.dataset.page)||1);renderSuppliers();renderBySupplier();}
    else if(action==='supplier-history-page'){state.supplierHistoryPage=Math.max(1,Number(a.dataset.page)||1);renderSuppliers();renderBySupplier();setTimeout(()=>document.querySelector('.supplier-history-panel')?.scrollIntoView({behavior:'smooth',block:'start'}),0);}
    else if(action==='view-client'){state.activeTab='clients';state.navGroupsOpen.clients=true;state.selectedClient=key;state.byClientDateFrom='';state.byClientDateTo='';state.byClientSortOrder='asc';state.clientHistoryPage=1;renderAll();setTimeout(()=>document.querySelector('.client-history-panel')?.scrollIntoView({behavior:'smooth',block:'start'}),0);}
    else if(action==='select-client'){state.selectedClient=state.selectedClient===key?null:key;state.byClientDateFrom='';state.byClientDateTo='';state.byClientSortOrder='asc';state.clientHistoryPage=1;renderAll();}
    else if(action==='clear-byclient-dates'){state.byClientDateFrom='';state.byClientDateTo='';state.clientHistoryPage=1;renderClients();renderByClient();}
    else if(action==='sort-byclient-date'){state.byClientSortOrder=a.dataset.order==='desc'?'desc':'asc';state.clientHistoryPage=1;renderClients();renderByClient();}
    else if(action==='view-supplier'){state.activeTab='suppliers';state.navGroupsOpen.suppliers=true;state.selectedSupplier=key;state.bySupplierDateFrom='';state.bySupplierDateTo='';state.bySupplierSortOrder='asc';state.supplierHistoryPage=1;renderAll();setTimeout(()=>document.querySelector('.supplier-history-panel')?.scrollIntoView({behavior:'smooth',block:'start'}),0);}
    else if(action==='select-supplier'){state.selectedSupplier=state.selectedSupplier===key?null:key;state.bySupplierDateFrom='';state.bySupplierDateTo='';state.bySupplierSortOrder='asc';state.supplierHistoryPage=1;renderAll();}
    else if(action==='clear-bysupplier-dates'){state.bySupplierDateFrom='';state.bySupplierDateTo='';state.supplierHistoryPage=1;renderSuppliers();renderBySupplier();}
    else if(action==='sort-bysupplier-date'){state.bySupplierSortOrder=a.dataset.order==='desc'?'desc':'asc';state.supplierHistoryPage=1;renderSuppliers();renderBySupplier();}
    else if(action==='delete-supplier-transaction'){
      const t=getSupplierTransaction(id);if(!t)return;state.modal={type:'confirm',title:'Supprimer cette transaction fournisseur ?',message:`La transaction de ${supplierName(t)} du ${formatDateFR(t.date)} sera supprimée.`,confirmLabel:'Supprimer',onConfirm:async()=>{deleteSupplierTransaction(id);await persist();showToast('Transaction fournisseur supprimée.');}};renderAll();
    }
    else if(action==='delete-supplier-payment'){
      const p=getSupplierPayment(paymentId);if(!p)return;state.modal={type:'confirm',title:`Supprimer ce ${toNumber(p.montant)<0?'retrait':'paiement'} fournisseur ?`,message:`Le mouvement de ${formatFCFA(p.montant)} du ${formatDateFR(p.date)} sera supprimé et le solde fournisseur recalculé.`,confirmLabel:'Supprimer le mouvement',onConfirm:async()=>{deleteSupplierPayment(paymentId);await persist();showToast('Mouvement fournisseur supprimé.');}};renderAll();
    }
    else if(action==='delete'){
      const t=getTransaction(id);if(!t)return;state.modal={type:'confirm',title:'Supprimer cette transaction ?',message:`La transaction de ${clientName(t)} du ${formatDateFR(t.date)}.`,confirmLabel:'Supprimer',onConfirm:async()=>{deleteTransaction(id);await persist();showToast('Transaction supprimée.');}};renderAll();
    }
    else if(action==='delete-payment'){
      const p=getPayment(paymentId);if(!p)return;state.modal={type:'confirm',title:`Supprimer ce ${toNumber(p.montant)<0?'retrait':'paiement'} ?`,message:`Le ${toNumber(p.montant)<0?'retrait':'paiement'} de ${formatFCFA(p.montant)} du ${formatDateFR(p.date)} sera supprimé et le solde client recalculé.`,confirmLabel:'Supprimer le mouvement',onConfirm:async()=>{deletePayment(paymentId);await persist();showToast('Paiement supprimé.');}};renderAll();
    }
    else if(action==='reset-all'){state.modal={type:'confirm',title:'Réinitialiser toutes les données ?',message:'Tous les clients, fournisseurs, transactions et paiements seront définitivement supprimés.',confirmLabel:'Tout réinitialiser',onConfirm:async()=>{state.clients=[];state.transactions=[];state.payments=[];state.suppliers=[];state.supplierTransactions=[];state.supplierPayments=[];state.swiftAccounts=[{id:makeId('swacc'),name:'Swift Ibrahim_Dubai',adjustment:4,operations:[],createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()}];state.selectedSwiftAccountId=state.swiftAccounts[0].id;state.swiftPageByAccount={};state.swiftCancelledSearch='';state.bankAccounts=[];state.selectedBankAccountId='';state.bankPageByAccount={};state.bankDateFromByAccount={};state.bankDateToByAccount={};state.bankSortOrderByAccount={};state.bankDashboardDateByAccount={};state.ttAccounts=[];state.selectedTTAccountId='';state.ttPageByAccount={};state.ttDateFromByAccount={};state.ttDateToByAccount={};state.ttSortOrderByAccount={};state.ttDashboardDateByAccount={};state.ttCancelledSearch='';state.selectedClient=null;state.selectedSupplier=null;await persist();showToast('Toutes les données ont été réinitialisées.');}};renderAll();}
    else if(action==='modal-cancel'){state.modal=null;renderAll();}
    else if(action==='modal-backdrop'&&e.target===a){state.modal=null;renderAll();}
    else if(action==='modal-confirm'){const cb=state.modal?.onConfirm;state.modal=null;if(cb)await cb();renderAll();}
  });

  window.addEventListener('hashchange',()=>{applyRouteFromHash();renderAll();});
  loadData();
})();

</script>
</body>
</html>
