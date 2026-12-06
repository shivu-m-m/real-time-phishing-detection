<%@ page language="java" contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Phishing URL Intelligence</title>
<style>
:root{color-scheme:dark;--bg:#061b28;--panel:#092333;--line:#18394b;--text:#f1f7fb;--muted:#91a9b8;--cyan:#18c8e9;--green:#00c58a;--blue:#1597d4}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 55% 0,#10354a 0,#071e2c 58%,#061722 100%);color:var(--text);font-family:Arial,Helvetica,sans-serif}.page{max-width:1180px;margin:0 auto;padding:24px 18px 48px}.top-rule{height:1px;background:#214354;margin:0 0 19px}.lookup-title{font-size:20px;margin:0 0 12px;font-weight:700}.tabs{display:flex;align-items:center;gap:0;margin-bottom:12px}.tab{padding:11px 14px;background:#071a27;color:#b8cbd7;border:1px solid #254454;font-size:13px}.tab:first-child{border-radius:8px 0 0 8px}.tab:last-child{border-radius:0 8px 8px 0}.tab.active{color:#00d99c;border-color:#007f68;background:#06271f}.tab.disabled{opacity:.72}.tab-hint{font-size:13px;color:#b1c3ce;margin-left:13px}.search-form{display:flex;gap:8px;margin-bottom:27px}.search-form input{flex:1;min-width:0;background:#061925;border:1px solid #284858;color:#6bd6ff;padding:12px 14px;border-radius:7px;font-size:14px;outline:none}.search-form input::placeholder{color:#7795a9}.search-form input:focus{border-color:var(--cyan);box-shadow:0 0 0 2px #18c8e922}.search-form button{border:0;border-radius:7px;background:#078dca;color:#fff;font-weight:bold;padding:0 18px;cursor:pointer;font-size:14px}.search-form button:hover{background:#0879aa}.intro{padding:24px 25px;background:linear-gradient(120deg,#0b293a,#071e2c);border:1px solid var(--line);border-radius:11px;margin-bottom:16px}.intro h2{font-size:18px;margin:0 0 8px}.intro p{margin:0;color:#a9bfcb;font-size:13px;line-height:1.6;max-width:850px}.cards{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:13px}.card{min-height:147px;background:linear-gradient(155deg,#0b293a,#071e2c);border:1px solid var(--line);border-radius:11px;padding:16px 15px;box-shadow:0 8px 22px #0002}.card-head{display:flex;align-items:center;gap:9px;margin-bottom:13px}.icon{font-size:19px;color:var(--cyan)}.card-title{font-size:13px;font-weight:700}.vendor{margin-left:auto;color:#607d91;font-size:11px}.card p{margin:0;color:var(--muted);font-size:12px;line-height:1.55}.hint{color:#607f91!important;font-size:11px!important;margin-top:8px!important}.footer{margin-top:20px;text-align:center;color:#607f91;font-size:11px}
@media(max-width:800px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:560px){.page{padding:16px 12px 30px}.search-form{flex-direction:column}.search-form button{padding:12px}.tab-hint{display:none}.cards{grid-template-columns:1fr}.intro{padding:19px}.lookup-title{font-size:18px}}
</style>
</head>
<body>
<main class="page">
    <div class="top-rule"></div>
    <nav style="display:flex;justify-content:flex-end;gap:16px;margin:-7px 0 14px;font-size:13px">
        <a href="<%= request.getContextPath() %>/index.jsp" style="color:#b4cbd7;text-decoration:none">Home</a>
        <a href="<%= request.getContextPath() %>/history" style="color:#68d5ff;text-decoration:none">Scan History</a>
    </nav>
    <h1 class="lookup-title">Look up a URL</h1>
    <div class="tabs" aria-label="Lookup type">
        <span class="tab active">&#10003; URL / Domain</span>
        <span class="tab-hint">Enter a URL or a domain, like https://teams.microsoft.com or slack.com</span>
    </div>
    <form class="search-form" action="<%= request.getContextPath() %>/scan" method="post">
        <input type="url" name="urlInput" placeholder="https://example.com" maxlength="2048" required aria-label="URL to scan">
        <button type="submit">&#9906; Look up</button>
    </form>

    <section class="intro">
        <h2>Phishing URL Intelligence</h2>
        <p>Check a website address using the project’s URL rules, trained machine-learning model, and phishing-feed lookup. When configured, AI adds a second opinion. Results show the risk score and the signals behind it.</p>
    </section>

    <section class="cards" aria-label="Detection features">
        <article class="card">
            <div class="card-head"><span class="icon">&#9678;</span><span class="card-title">URL Intelligence</span><span class="vendor">LOCAL</span></div>
            <p>Checks URL structure and suspicious characteristics.</p>
            <p class="hint">Enter a website address above to begin.</p>
        </article>
        <article class="card">
            <div class="card-head"><span class="icon" style="color:#ff6474">&#9888;</span><span class="card-title">Phishing Intelligence</span><span class="vendor">ML</span></div>
            <p>Combines local URL signals with the trained phishing model.</p>
            <p class="hint">Model estimate is shown with each scan.</p>
        </article>
<article class="card">
            <div class="card-head"><span class="icon">&#9673;</span><span class="card-title">AI Intelligence</span><span class="vendor">AI</span></div>
            <p>Can review the URL text and local detector signals when an AI provider is configured.</p>
            <p class="hint">AI does not visit the website; its result is advisory.</p>
        </article>
    </section>
    <footer class="footer">Phishing URL Detection System &middot; Scan carefully and verify suspicious links.</footer>
</main>
</body>
</html>