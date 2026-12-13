const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const toHex = (bytes) => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2,"0")).join("");
async function derive(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return toHex(await crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode(salt),iterations:100000,hash:"SHA-256"},key,256));
}
function cookie(request) {
  const raw = request.headers.get("Cookie") || "";
  return raw.split(";").map(x=>x.trim()).find(x=>x.startsWith("hermes_session="))?.slice(15) || "";
}
async function currentUser(request, env) {
  const token = cookie(request);
  if (!token) return null;
  const row = await env.DB.prepare("SELECT u.id,u.first_name,u.last_name,u.username,u.role,u.specialty FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1")
    .bind(await sha(token), new Date().toISOString()).first();
  return row || null;
}
async function sha(value) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(value)));
}
const headers = { "content-type":"application/json; charset=utf-8" };
async function handle(request, env) {
  const url = new URL(request.url);
  if (url.pathname.startsWith("/api/")) {
    if (request.method === "OPTIONS") return new Response(null,{status:204,headers:{...headers,"access-control-allow-origin":url.origin,"access-control-allow-credentials":"true","access-control-allow-headers":"content-type","access-control-allow-methods":"GET,POST,OPTIONS"}});
    try {
      if (url.pathname === "/api/setup/status" && request.method === "GET") {
        const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='manager'").first();
        return json({available: Number(row?.n || 0) === 0});
      }
      if (url.pathname === "/api/setup/manager" && request.method === "POST") {
        const body = await request.json();
        if (!env.HERMES_SETUP_KEY || body.setupKey !== env.HERMES_SETUP_KEY) return json({error:"کلید راه‌اندازی نادرست است."},403);
        if (!/^[\p{L}0-9_.-]{3,32}$/u.test(body.username || "") || (body.password || "").length < 12) return json({error:"نام کاربری نامعتبر است یا رمز عبور کمتر از ۱۲ نویسه است."},400);
        if (!body.firstName?.trim() || !body.lastName?.trim()) return json({error:"نام و نام خانوادگی الزامی است."},400);
        const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='manager'").first();
        if (Number(count?.n || 0) > 0) return json({error:"مدیر اصلی قبلاً ساخته شده و راه‌اندازی قفل است."},409);
        const id=uid(), salt=uid(), hash=await derive(body.password,salt);
        await env.DB.prepare("INSERT INTO users(id,first_name,last_name,username,password_hash,password_salt,role) VALUES(?,?,?,?,?,?,'manager')")
          .bind(id,body.firstName.trim(),body.lastName.trim(),body.username,hash,salt).run();
        return json({ok:true,message:"حساب مدیر اصلی ساخته شد. اکنون وارد شوید."},201);
      }
      if (url.pathname === "/api/auth/login" && request.method === "POST") {
        const body=await request.json();
        const user=await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1").bind(body.username || "").first();
        if (!user || await derive(body.password || "",user.password_salt) !== user.password_hash) return json({error:"نام کاربری یا رمز عبور اشتباه است."},401);
        const token=uid()+uid(), tokenHash=await sha(token), expires=new Date(Date.now()+7*86400000).toISOString();
        await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(tokenHash,user.id,expires).run();
        return new Response(JSON.stringify({ok:true,user:{id:user.id,firstName:user.first_name,lastName:user.last_name,role:user.role}}),{headers:{"content-type":"application/json","set-cookie":`hermes_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`,"cache-control":"no-store"}});
      }
      if (url.pathname === "/api/auth/me" && request.method === "GET") {
        const user=await currentUser(request,env);
        return user ? json({user}) : json({error:"وارد حساب نشوید."},401);
      }
      if (url.pathname === "/api/auth/logout" && request.method === "POST") {
        const token=cookie(request);
        if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(token)).run();
        return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","set-cookie":"hermes_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"}});
      }
      const user=await currentUser(request,env);
      if(!user) return json({error:"برای ادامه وارد شوید."},401);
      if(url.pathname==="/api/dashboard" && request.method==="GET") {
        if(user.role==="manager") {
          const [today,customers,pending]=await Promise.all([
            env.DB.prepare("SELECT COUNT(*) n FROM appointments WHERE date(starts_at)=date('now','localtime') AND status='booked'").first(),
            env.DB.prepare("SELECT COUNT(*) n FROM customers").first(),
            env.DB.prepare("SELECT COUNT(*) n FROM appointment_requests WHERE status='pending'").first()
          ]);
          return json({user,stats:{today:today.n,customers:customers.n,pending:pending.n}});
        }
        return json({user,stats:{today:0,customers:0,pending:0}});
      }
      return json({error:"این بخش هنوز در نسخه بعدی فعال می‌شود."},404);
    } catch(e) { console.error("HERMES_API_ERROR", url.pathname, e?.stack || e); return json({error:"خطای داخلی سامانه."},500); }
  }
  return env.ASSETS.fetch(request);
}
export default { fetch: handle };
