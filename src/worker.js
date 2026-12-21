const json = (data, status = 200) => new Response(JSON.stringify(data), {status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
const sha = async value => hex(await crypto.subtle.digest("SHA-256",enc.encode(value)));
async function derive(password,salt){
  const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode(salt),iterations:100000,hash:"SHA-256"},key,256));
}
const cookie = req => {
  const auth=req.headers.get("Authorization")||"";
  if(auth.startsWith("Bearer "))return auth.slice(7).trim();
  return (req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("hermes_session="))?.slice(15)||"";
};
async function currentUser(req,env){
  const token=cookie(req); if(!token)return null;
  return await env.DB.prepare("SELECT u.id,u.first_name,u.last_name,u.username,u.role,u.specialty,u.phone FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1").bind(await sha(token),new Date().toISOString()).first();
}
const bodyOf = req => req.json();
async function authBuckets(req,username){
  const ip=req.headers.get("CF-Connecting-IP")||"unknown";
  const normalized=String(username||"").trim().toLowerCase();
  return ["ip:"+await sha(ip),"account:"+await sha(ip+"|"+normalized)];
}
async function authFailures(req,env,username){
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS auth_attempts(bucket TEXT PRIMARY KEY,failures INTEGER NOT NULL DEFAULT 0,window_started INTEGER NOT NULL,updated_at INTEGER NOT NULL)").run();
  const buckets=await authBuckets(req,username),now=Math.floor(Date.now()/1000),windowStart=now-900;
  const rows=await env.DB.prepare("SELECT bucket,failures,window_started FROM auth_attempts WHERE bucket IN (?,?)").bind(...buckets).all();
  return Math.max(0,...rows.results.map(r=>Number(r.window_started)<windowStart?0:Number(r.failures)||0));
}
async function recordAuthFailure(req,env,username){
  const buckets=await authBuckets(req,username),now=Math.floor(Date.now()/1000),cutoff=now-900;
  await env.DB.batch(buckets.map(bucket=>env.DB.prepare("INSERT INTO auth_attempts(bucket,failures,window_started,updated_at) VALUES(?,1,?,?) ON CONFLICT(bucket) DO UPDATE SET failures=CASE WHEN auth_attempts.window_started<? THEN 1 ELSE auth_attempts.failures+1 END,window_started=CASE WHEN auth_attempts.window_started<? THEN excluded.window_started ELSE auth_attempts.window_started END,updated_at=excluded.updated_at").bind(bucket,now,now,cutoff,cutoff)));
}
async function clearAuthFailures(req,env,username){
  const buckets=await authBuckets(req,username);
  await env.DB.prepare("DELETE FROM auth_attempts WHERE bucket IN (?,?)").bind(...buckets).run();
}
const tehranDate = () => new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Tehran",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date());
const plusDays = (date,n) => {const d=new Date(date+"T12:00:00Z");d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10)};
const dateOf = s => String(s||"").slice(0,10);
const timeOf = s => String(s||"").slice(11,16);
const stamp = (date,time) => date+"T"+time+":00+03:30";
const isFriday = date => new Date(date+"T12:00:00Z").getUTCDay()===5;
const validSlot = (date,time) => /^\d{4}-\d{2}-\d{2}$/.test(date)&&date>=tehranDate()&&/^([01]\d|2[0-3]):[0-5]\d$/.test(time)&&!isFriday(date)&&Number(time.slice(0,2))>=16&&Number(time.slice(0,2))<20&&["00","30"].includes(time.slice(3,5));
const audit = (env,actor,action,type,id,details="") => env.DB.prepare("INSERT INTO audit_log(id,actor_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?,?)").bind(uid(),actor,action,type,id,details);
async function serviceOccupied(env,serviceId,date,time,exceptId){
  let q="SELECT id FROM appointments WHERE service_id=? AND starts_at=? AND status='booked'";
  const args=[serviceId,stamp(date,time)];
  if(exceptId){q+=" AND id<>?";args.push(exceptId)}
  return !!(await env.DB.prepare(q).bind(...args).first());
}
async function canSeeCustomer(env,user,customerId){
  if(user.role==="manager")return true;
  if(user.role==="customer"){
    const c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=? AND id=?").bind(user.id,customerId).first();return !!c;
  }
  return !!(await env.DB.prepare("SELECT id FROM appointments WHERE customer_id=? AND operator_id=? LIMIT 1").bind(customerId,user.id).first());
}
async function handleApi(req,env){
  const url=new URL(req.url),p=url.pathname;
  if(!p.startsWith("/api/"))return env.ASSETS.fetch(req);
  try{
    if(p==="/api/setup/status"&&req.method==="GET"){
      const row=await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='manager'").first();return json({available:Number(row?.n||0)===0});
    }
    if(p==="/api/setup/manager"&&req.method==="POST"){
      const b=await bodyOf(req);
      if(!env.HERMES_SETUP_KEY||b.setupKey!==env.HERMES_SETUP_KEY)return json({error:"کلید راه‌اندازی نادرست است."},403);
      if(!/^[\p{L}0-9_.-]{3,32}$/u.test(b.username||"")||(b.password||"").length<12)return json({error:"نام کاربری نامعتبر است یا رمز عبور کمتر از ۱۲ نویسه است."},400);
      if(!b.firstName?.trim()||!b.lastName?.trim())return json({error:"نام و نام خانوادگی الزامی است."},400);
      const n=await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='manager'").first();if(Number(n?.n||0)>0)return json({error:"مدیر اصلی قبلاً ساخته شده است."},409);
      const id=uid(),salt=uid(),hash=await derive(b.password,salt);
      await env.DB.prepare("INSERT INTO users(id,first_name,last_name,username,password_hash,password_salt,role) VALUES(?,?,?,?,?,?,'manager')").bind(id,b.firstName.trim(),b.lastName.trim(),b.username,hash,salt).run();
      return json({ok:true,message:"حساب مدیر اصلی ساخته شد."},201);
    }
    if(p==="/api/auth/login"&&req.method==="POST"){
      const b=await bodyOf(req),username=String(b.username||"").trim();
      if(await authFailures(req,env,username)>=10)return json({error:"تعداد تلاش‌های ناموفق زیاد است. ۱۵ دقیقه دیگر دوباره امتحان کنید."},429);
      const u=await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1").bind(username).first();
      if(!u||await derive(b.password||"",u.password_salt)!==u.password_hash){await recordAuthFailure(req,env,username);return json({error:"نام کاربری یا رمز عبور اشتباه است."},401);}
      await clearAuthFailures(req,env,username);
      const token=uid()+uid(),expires=new Date(Date.now()+7*86400000).toISOString();
      await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await sha(token),u.id,expires).run();
      return new Response(JSON.stringify({ok:true,token,user:{id:u.id,firstName:u.first_name,lastName:u.last_name,role:u.role}}),{headers:{"content-type":"application/json","cache-control":"no-store","cache-control":"no-store"}});
    }
    if(p==="/api/auth/logout"&&req.method==="POST"){
      const t=cookie(req);if(t)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(t)).run();
      return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","cache-control":"no-store"}});
    }
    const user=await currentUser(req,env);
    if(p==="/api/auth/me"&&req.method==="GET")return user?json({user}):json({error:"وارد حساب شوید."},401);
    if(!user)return json({error:"برای ادامه وارد شوید."},401);

    if(p==="/api/account/password"&&req.method==="POST"){
      const b=await bodyOf(req);
      if(!b.currentPassword||String(b.newPassword||"").length<12)return json({error:"رمز قبلی و رمز جدید حداقل ۱۲ نویسه‌ای را وارد کنید."},400);
      const record=await env.DB.prepare("SELECT password_hash,password_salt FROM users WHERE id=?").bind(user.id).first();
      if(!record||await derive(b.currentPassword,record.password_salt)!==record.password_hash)return json({error:"رمز عبور فعلی صحیح نیست."},403);
      const salt=uid(),hash=await derive(b.newPassword,salt);
      await env.DB.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=?").bind(hash,salt,user.id).run();
      await audit(env,user.id,"password_change","user",user.id,"self");
      return json({ok:true});
    }
    if(p==="/api/dashboard"&&req.method==="GET"){
      if(user.role==="customer"){
        const c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(user.id).first();
        const next=c?await env.DB.prepare("SELECT a.*,s.name service_name,u.first_name operator_first,u.last_name operator_last FROM appointments a JOIN services s ON s.id=a.service_id LEFT JOIN users u ON u.id=a.operator_id WHERE a.customer_id=? AND a.status='booked' AND a.starts_at>=? ORDER BY a.starts_at LIMIT 1").bind(c.id,stamp(tehranDate(),"00:00")).first():null;
        return json({user,stats:{today:0,customers:0,pending:0},next});
      }
      const today=tehranDate(),tomorrow=plusDays(today,1);
      const scope=user.role==="operator"?" AND instr(','||?||',', ','||s.specialty||',')>0":"",args=user.role==="operator"?[stamp(today,"00:00"),stamp(tomorrow,"00:00"),user.specialty]:[stamp(today,"00:00"),stamp(tomorrow,"00:00")];
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
      const [q,customers,pending]=await Promise.all([
        env.DB.prepare("SELECT COUNT(*) n FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.status='booked' AND a.starts_at>=? AND a.starts_at<?"+scope).bind(...args).first(),
        user.role==="manager"
          ? env.DB.prepare("SELECT COUNT(*) n FROM customers").first()
          : env.DB.prepare("SELECT COUNT(DISTINCT a.customer_id) n FROM appointments a JOIN services s ON s.id=a.service_id WHERE instr(','||?||',', ','||s.specialty||',')>0").bind(user.specialty).first(),
        user.role==="manager"
          ? env.DB.prepare("SELECT (SELECT COUNT(*) FROM appointment_requests WHERE status='pending')+(SELECT COUNT(*) FROM booking_requests WHERE status='pending') n").first()
          : Promise.resolve({n:0})
      ]);
      return json({user,stats:{today:q.n,customers:customers.n,pending:pending.n}});
    }
    if(p==="/api/services"&&req.method==="GET")return json({services:(await env.DB.prepare("SELECT * FROM services WHERE active=1 ORDER BY name").all()).results});
    if(p==="/api/operators"&&req.method==="GET"){
      const specialty=url.searchParams.get("specialty");
      let q="SELECT id,first_name,last_name,specialty FROM users WHERE role='operator' AND active=1",a=[];
      if(specialty){q+=" AND instr(','||specialty||',', ','||?||',')>0";a.push(specialty)}
      return json({operators:(await env.DB.prepare(q+" ORDER BY first_name").bind(...a).all()).results});
    }
    if(p==="/api/users"&&req.method==="GET"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS customer_booking_blocks(user_id TEXT PRIMARY KEY,blocked INTEGER NOT NULL DEFAULT 0,updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
      return json({users:(await env.DB.prepare("SELECT u.id,u.first_name,u.last_name,u.username,u.phone,u.role,u.specialty,u.active,u.created_at,COALESCE(b.blocked,0) booking_blocked FROM users u LEFT JOIN customer_booking_blocks b ON b.user_id=u.id ORDER BY u.created_at DESC").all()).results});
    }
    if(p==="/api/users"&&req.method==="POST"){
      if(user.role!=="manager")return json({error:"فقط مدیر می‌تواند حساب بسازد."},403);
      const b=await bodyOf(req);
      if(!["manager","operator","customer"].includes(b.role)||!b.firstName?.trim()||!b.lastName?.trim()||!/^[\p{L}0-9_.-]{3,32}$/u.test(b.username||"")||(b.password||"").length<12)return json({error:"اطلاعات حساب کامل نیست؛ رمز باید حداقل ۱۲ نویسه باشد."},400);
      const specialties=Array.isArray(b.specialties)?[...new Set(b.specialties.filter(x=>["laser","rf","slimming"].includes(x)))]: (["laser","rf","slimming"].includes(b.specialty)?[b.specialty]:[]);
      if(b.role==="operator"&&(!specialties.length||!b.phone?.trim()))return json({error:"شماره تماس و حداقل یک خدمت برای اپراتور الزامی است."},400);
      const id=uid(),salt=uid(),hash=await derive(b.password,salt);
      await env.DB.prepare("INSERT INTO users(id,first_name,last_name,username,phone,password_hash,password_salt,role,specialty) VALUES(?,?,?,?,?,?,?,?,?)").bind(id,b.firstName.trim(),b.lastName.trim(),b.username,b.phone||null,hash,salt,b.role,b.role==="operator"?specialties.join(","):null).run();
      if(b.role==="customer")await env.DB.prepare("INSERT INTO customers(id,user_id,first_name,last_name,phone) VALUES(?,?,?,?,?)").bind(uid(),id,b.firstName.trim(),b.lastName.trim(),b.phone||"").run();
      await audit(env,user.id,"create","user",id,b.role);
      return json({ok:true,id},201);
    }
    const userMatch=p.match(/^\/api\/users\/([^/]+)$/);
    if(userMatch&&req.method==="PATCH"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const b=await bodyOf(req),id=userMatch[1];
      if(b.firstName!==undefined||b.lastName!==undefined||b.username!==undefined||b.phone!==undefined){
        const target=await env.DB.prepare("SELECT id,role FROM users WHERE id=?").bind(id).first();
        if(!target)return json({error:"حساب پیدا نشد."},404);
        if(target.role!=="operator")return json({error:"ویرایش اطلاعات این حساب از این بخش مجاز نیست."},403);
        if(b.username!==undefined&&!/^[\p{L}0-9_.-]{3,32}$/u.test(b.username||""))return json({error:"نام کاربری باید ۳ تا ۳۲ نویسه باشد."},400);
        await env.DB.prepare("UPDATE users SET first_name=COALESCE(?,first_name),last_name=COALESCE(?,last_name),username=COALESCE(?,username),phone=COALESCE(?,phone) WHERE id=? AND role='operator'").bind(b.firstName?.trim()||null,b.lastName?.trim()||null,b.username?.trim()||null,b.phone?.trim()||null,id).run();
      }
      if(b.newPassword!==undefined){
        if(String(b.newPassword).length<12)return json({error:"رمز جدید باید حداقل ۱۲ نویسه باشد."},400);
        const salt=uid(),hash=await derive(b.newPassword,salt);
        await env.DB.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=? AND role='operator'").bind(hash,salt,id).run();
      }
      if(b.active!==undefined)await env.DB.prepare("UPDATE users SET active=? WHERE id=? AND role<>'manager'").bind(b.active?1:0,id).run();
      if(b.bookingBlocked!==undefined){
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS customer_booking_blocks(user_id TEXT PRIMARY KEY,blocked INTEGER NOT NULL DEFAULT 0,updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
        await env.DB.prepare("INSERT INTO customer_booking_blocks(user_id,blocked) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET blocked=excluded.blocked,updated_at=CURRENT_TIMESTAMP").bind(id,b.bookingBlocked?1:0).run();
      }
      if(b.cancelAllAppointments){
        const c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(id).first();
        if(c)await env.DB.prepare("UPDATE appointments SET status='cancelled' WHERE customer_id=? AND status IN ('booked','pending')").bind(c.id).run();
        if(c)await env.DB.prepare("UPDATE appointment_requests SET status='rejected',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE customer_id=? AND status='pending'").bind(user.id,c.id).run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
        if(c)await env.DB.prepare("UPDATE booking_requests SET status='rejected',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE customer_id=? AND status='pending'").bind(user.id,c.id).run();
      }
      if(Array.isArray(b.specialties)){const specialties=[...new Set(b.specialties.filter(x=>["laser","rf","slimming"].includes(x)))];if(!specialties.length)return json({error:"حداقل یک خدمت انتخاب کنید."},400);await env.DB.prepare("UPDATE users SET specialty=? WHERE id=? AND role='operator'").bind(specialties.join(","),id).run();}
      await audit(env,user.id,"update","user",id,JSON.stringify(b));return json({ok:true});
    }
    if(userMatch&&req.method==="DELETE"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const id=userMatch[1],operator=await env.DB.prepare("SELECT id,role,first_name,last_name FROM users WHERE id=? AND role='operator'").bind(id).first();
      if(operator){
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
        await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(id).run();
        await env.DB.prepare("UPDATE booking_requests SET status='rejected',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE operator_id=? AND status='pending'").bind(user.id,id).run();
        // Keep appointment rows as history; LEFT JOINs allow them to remain visible after account deletion.
        await env.DB.prepare("DELETE FROM users WHERE id=? AND role='operator'").bind(id).run();
        await audit(env,user.id,"delete","user",id,"operator account; appointment history preserved");
        return json({ok:true,message:"حساب اپراتور حذف شد؛ سوابق نوبت‌ها حفظ شدند."});
      }
      const target=await env.DB.prepare("SELECT id,role FROM users WHERE id=? AND role='customer'").bind(id).first();
      if(!target)return json({error:"حساب مشتری پیدا نشد."},404);
      const c=await env.DB.prepare("SELECT id,first_name,last_name FROM customers WHERE user_id=?").bind(id).first();
      let total=0,upcoming=0;
      if(c){
        const history=await env.DB.prepare("SELECT COUNT(*) total,SUM(CASE WHEN starts_at>=datetime('now') AND status IN ('booked','pending') THEN 1 ELSE 0 END) upcoming FROM appointments WHERE customer_id=?").bind(c.id).first();
        total=Number(history?.total||0);upcoming=Number(history?.upcoming||0);
        if(total&&!url.searchParams.get("force"))return json({error:"این حساب سابقه خدمات دارد.",history:{total,upcoming,customerName:c.first_name+" "+c.last_name}},409);
        await env.DB.prepare("DELETE FROM appointment_requests WHERE customer_id=?").bind(c.id).run();
        await env.DB.prepare("DELETE FROM appointments WHERE customer_id=?").bind(c.id).run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
        await env.DB.prepare("DELETE FROM booking_requests WHERE customer_id=?").bind(c.id).run();
        await env.DB.prepare("DELETE FROM customers WHERE id=?").bind(c.id).run();
      }
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS customer_booking_blocks(user_id TEXT PRIMARY KEY,blocked INTEGER NOT NULL DEFAULT 0,updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
      await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(id).run();
      await env.DB.prepare("DELETE FROM customer_booking_blocks WHERE user_id=?").bind(id).run();
      await env.DB.prepare("DELETE FROM users WHERE id=?").bind(id).run();
      await audit(env,user.id,"delete","user",id,"customer account and records; appointments="+total);
      return json({ok:true,deletedAppointments:total});
    }
    if(p==="/api/customers"&&req.method==="GET"){
      let q="SELECT DISTINCT c.* FROM customers c",a=[];
      if(user.role==="operator")return json({error:"دسترسی ندارید."},403);
      else if(user.role==="customer"){q+=" WHERE c.user_id=?";a.push(user.id)}
      else q+=" WHERE 1=1";
      const search=url.searchParams.get("q");if(search){q+=" AND (c.first_name LIKE ? OR c.last_name LIKE ? OR c.phone LIKE ?)";a.push("%"+search+"%","%"+search+"%","%"+search+"%")}
      q+=" ORDER BY c.last_name,c.first_name LIMIT 200";
      return json({customers:(await env.DB.prepare(q).bind(...a).all()).results});
    }
    if(p==="/api/customers"&&req.method==="POST"){
      if(user.role!=="manager")return json({error:"فقط مدیر می‌تواند مراجعه‌کننده جدید ثبت کند."},403);
      const b=await bodyOf(req);if(!b.firstName?.trim()||!b.lastName?.trim()||!b.phone?.trim())return json({error:"نام، نام خانوادگی و شماره تماس الزامی است."},400);
      const id=uid();
      if(b.createAccount){
        if(!/^[\p{L}0-9_.-]{3,32}$/u.test(b.username||"")||(b.password||"").length<12)return json({error:"برای حساب مشتری نام کاربری و رمز حداقل ۱۲ نویسه‌ای لازم است."},400);
        const uid2=uid(),salt=uid(),hash=await derive(b.password,salt);
        await env.DB.prepare("INSERT INTO users(id,first_name,last_name,username,phone,password_hash,password_salt,role) VALUES(?,?,?,?,?,?,?,'customer')").bind(uid2,b.firstName.trim(),b.lastName.trim(),b.username,b.phone,hash,salt).run();
        await env.DB.prepare("INSERT INTO customers(id,user_id,first_name,last_name,phone,notes) VALUES(?,?,?,?,?,?)").bind(id,uid2,b.firstName.trim(),b.lastName.trim(),b.phone,b.notes||null).run();
      }else await env.DB.prepare("INSERT INTO customers(id,first_name,last_name,phone,notes) VALUES(?,?,?,?,?)").bind(id,b.firstName.trim(),b.lastName.trim(),b.phone,b.notes||null).run();
      await audit(env,user.id,"create","customer",id);return json({ok:true,id},201);
    }
    const customerMatch=p.match(/^\/api\/customers\/([^/]+)$/);
    if(customerMatch&&req.method==="DELETE"){
      if(user.role!=="manager")return json({error:"فقط مدیر می‌تواند مراجعه‌کننده را حذف کند."},403);
      const customer=await env.DB.prepare("SELECT id,user_id,first_name,last_name FROM customers WHERE id=?").bind(customerMatch[1]).first();
      if(!customer)return json({error:"مراجعه‌کننده پیدا نشد."},404);
      const history=await env.DB.prepare("SELECT COUNT(*) total,SUM(CASE WHEN starts_at>=datetime('now') AND status IN ('booked','pending') THEN 1 ELSE 0 END) upcoming FROM appointments WHERE customer_id=?").bind(customer.id).first();
      const total=Number(history?.total||0),upcoming=Number(history?.upcoming||0);
      if(total&&!url.searchParams.get("force"))return json({error:"این مراجعه‌کننده سابقه خدمات دارد.",history:{total,upcoming}},409);
      await audit(env,user.id,"delete","customer",customer.id,customer.first_name+" "+customer.last_name+"; appointments="+total);
      await env.DB.prepare("DELETE FROM appointment_requests WHERE customer_id=?").bind(customer.id).run();
      await env.DB.prepare("DELETE FROM appointments WHERE customer_id=?").bind(customer.id).run();
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
      await env.DB.prepare("DELETE FROM booking_requests WHERE customer_id=?").bind(customer.id).run();
      if(customer.user_id){
        await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(customer.user_id).run();
        await env.DB.prepare("DELETE FROM customer_booking_blocks WHERE user_id=?").bind(customer.user_id).run();
        await env.DB.prepare("DELETE FROM users WHERE id=? AND role='customer'").bind(customer.user_id).run();
      }
      await env.DB.prepare("DELETE FROM customers WHERE id=?").bind(customer.id).run();
      return json({ok:true,deletedAppointments:total});
    }
    if(customerMatch&&req.method==="PATCH"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const b=await bodyOf(req);await env.DB.prepare("UPDATE customers SET first_name=COALESCE(?,first_name),last_name=COALESCE(?,last_name),phone=COALESCE(?,phone),notes=COALESCE(?,notes) WHERE id=?").bind(b.firstName||null,b.lastName||null,b.phone||null,b.notes??null,customerMatch[1]).run();return json({ok:true});
    }
    if(p==="/api/availability/month"&&req.method==="GET"){
      const month=url.searchParams.get("month"),operatorId=url.searchParams.get("operatorId"),serviceId=url.searchParams.get("serviceId");
      if(!/^\d{4}-\d{2}$/.test(month||""))return json({error:"ماه نامعتبر است."},400);
      const service=await env.DB.prepare("SELECT id,specialty FROM services WHERE id=? AND active=1").bind(serviceId||"").first();if(!service)return json({error:"خدمت معتبر نیست."},400);
      const start=month+"-01",md=new Date(start+"T12:00:00Z");md.setUTCMonth(md.getUTCMonth()+1);const end=md.toISOString().slice(0,10);
      const counts={},excludeId=url.searchParams.get("excludeId");
      if(excludeId){if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);const own=await env.DB.prepare("SELECT id FROM appointments WHERE id=? AND service_id=? AND status='booked'").bind(excludeId,service.id).first();if(!own)return json({error:"نوبت قابل ویرایش پیدا نشد."},404)}
      const rows=(await env.DB.prepare("SELECT starts_at,COUNT(*) n FROM appointments WHERE service_id=? AND starts_at>=? AND starts_at<? AND status='booked' AND (? IS NULL OR id<>?) GROUP BY starts_at").bind(service.id,stamp(start,"00:00"),stamp(end,"00:00"),excludeId,excludeId).all()).results;
      for(const row of rows){const d=dateOf(row.starts_at);counts[d]=(counts[d]||0)+Number(row.n||0)}
      const disabled=[];for(let d=start;d<end;d=plusDays(d,1)){if(isFriday(d)||(d>=tehranDate()&&counts[d]>=8))disabled.push(d)}
      return json({month,disabledDates:disabled,fullDates:Object.keys(counts).filter(d=>counts[d]>=8)});
    }
    if(p==="/api/availability"&&req.method==="GET"){
      const date=url.searchParams.get("date"),operatorId=url.searchParams.get("operatorId"),serviceId=url.searchParams.get("serviceId"),excludeId=url.searchParams.get("excludeId");
      if(!date||!serviceId)return json({error:"تاریخ و خدمت الزامی است."},400);
      const service=await env.DB.prepare("SELECT id,specialty FROM services WHERE id=? AND active=1").bind(serviceId).first();if(!service)return json({error:"خدمت معتبر نیست."},400);
      if(excludeId){if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);const own=await env.DB.prepare("SELECT id FROM appointments WHERE id=? AND service_id=? AND status='booked'").bind(excludeId,service.id).first();if(!own)return json({error:"نوبت قابل ویرایش پیدا نشد."},404)}
      const serviceBookings={};
      const serviceRows=(await env.DB.prepare("SELECT starts_at,COUNT(*) n FROM appointments WHERE service_id=? AND starts_at>=? AND starts_at<? AND status='booked' AND (? IS NULL OR id<>?) GROUP BY starts_at").bind(service.id,stamp(date,"00:00"),stamp(plusDays(date,1),"00:00"),excludeId,excludeId).all()).results;
      for(const row of serviceRows)serviceBookings[timeOf(row.starts_at)]=Number(row.n||0);
      const slots=[];for(let h=16;h<20;h++)for(let m of [0,30]){const t=String(h).padStart(2,"0")+":"+String(m).padStart(2,"0");slots.push({time:t,available:!isFriday(date)&&Number(serviceBookings[t]||0)===0})}
      return json({date,closed:isFriday(date),slots});
    }
    if(p==="/api/appointments"&&req.method==="GET"){
      let q="SELECT a.*,c.first_name customer_first,c.last_name customer_last,c.phone customer_phone,s.name service_name,s.specialty,u.first_name operator_first,u.last_name operator_last FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN services s ON s.id=a.service_id LEFT JOIN users u ON u.id=a.operator_id WHERE a.status<>'cancelled'",a=[];
      const from=url.searchParams.get("from"),to=url.searchParams.get("to");
      if(from){q+=" AND a.starts_at>=?";a.push(from)}
      if(to){q+=" AND a.starts_at<?";a.push(to)}
      if(user.role==="operator"){q+=" AND instr(','||?||',', ','||s.specialty||',')>0";a.push(user.specialty)}
      if(user.role==="customer"){q+=" AND a.customer_id IN (SELECT id FROM customers WHERE user_id=?)";a.push(user.id)}
      const status=url.searchParams.get("status");if(status){q+=" AND a.status=?";a.push(status)}
      const customerId=url.searchParams.get("customerId");if(customerId&&user.role!=="customer"){q+=" AND a.customer_id=?";a.push(customerId)}
      q+=" ORDER BY a.starts_at LIMIT 500";
      return json({appointments:(await env.DB.prepare(q).bind(...a).all()).results});
    }
    if(p==="/api/appointments"&&req.method==="POST"){
      if(!["manager","customer"].includes(user.role))return json({error:"دسترسی برای رزرو نوبت ندارید."},403);
      const b=await bodyOf(req),service=await env.DB.prepare("SELECT * FROM services WHERE id=? AND active=1").bind(b.serviceId).first();
      if(!service)return json({error:"خدمت معتبر نیست."},400);
      let customerId=b.customerId,operatorId=user.id;
      if(user.role==="customer"){
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS customer_booking_blocks(user_id TEXT PRIMARY KEY,blocked INTEGER NOT NULL DEFAULT 0,updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
        const blocked=await env.DB.prepare("SELECT blocked FROM customer_booking_blocks WHERE user_id=?").bind(user.id).first();
        if(Number(blocked?.blocked||0)===1)return json({error:"امکان رزرو آنلاین برای حساب شما غیرفعال شده است. برای هماهنگی با کلینیک تماس بگیرید."},403);
        const own=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(user.id).first();
        if(!own)return json({error:"پرونده مشتری به حساب شما متصل نیست."},404);
        customerId=own.id;
        const assigned=await env.DB.prepare("SELECT id FROM users WHERE role='operator' AND active=1 AND instr(','||specialty||',', ','||?||',')>0 ORDER BY created_at,id LIMIT 1").bind(service.specialty).first();
        if(assigned)operatorId=assigned.id;
        else {const manager=await env.DB.prepare("SELECT id FROM users WHERE role='manager' AND active=1 ORDER BY created_at LIMIT 1").first();if(!manager)return json({error:"در حال حاضر امکان ثبت نوبت وجود ندارد."},503);operatorId=manager.id;}
      }else {
        if(!await canSeeCustomer(env,user,customerId))return json({error:"دسترسی به پرونده مراجعه‌کننده ندارید."},403);
        const assigned=await env.DB.prepare("SELECT id FROM users WHERE role='operator' AND active=1 AND instr(','||specialty||',', ','||?||',')>0 ORDER BY created_at,id LIMIT 1").bind(service.specialty).first();
        if(assigned)operatorId=assigned.id;
      }
      const count=user.role==="customer"?1:Math.max(1,Math.min(30,Number(b.sessionCount)||1)),date=dateOf(b.startsAt),time=timeOf(b.startsAt);
      if(!validSlot(date,time))return json({error:"زمان نوبت باید شنبه تا پنجشنبه بین ۱۶ تا ۲۰ و در بازه نیم‌ساعته باشد."},400);
      const entries=[];
      let previousDate=date;
      for(let i=0;i<count;i++){
        let d=i===0?date:plusDays(previousDate,service.interval_days);
        // Keep the configured interval from the actual previous session.
        // If the calculated date is Friday, shift it to Saturday; subsequent
        // sessions are then calculated from this shifted date.
        if(isFriday(d))d=plusDays(d,1);
        if(!validSlot(d,time))return json({error:"یکی از تاریخ‌های جلسات دوره خارج از روزها یا ساعت کاری مجاز است."},400);
        if(entries.some(x=>x.date===d))return json({error:"تاریخ جلسات با فاصله انتخاب‌شده تداخل دارد. فاصله جلسات را تغییر دهید."},409);
        if(await serviceOccupied(env,service.id,d,time))return json({error:"این ساعت برای این خدمت پر است. ساعت دیگری انتخاب کنید."},409);
        entries.push({id:uid(),date:d});
        previousDate=d;
      }
      if(user.role==="customer"){
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
        const pending=await env.DB.prepare("SELECT id FROM booking_requests WHERE customer_id=? AND status='pending'").bind(customerId).first();
        if(pending)return json({error:"شما یک درخواست رزرو در انتظار بررسی دارید. پس از بررسی مدیر می‌توانید درخواست دیگری ثبت کنید."},409);
        const id=uid();
        await env.DB.prepare("INSERT INTO booking_requests(id,customer_id,service_id,operator_id,starts_at,status) VALUES(?,?,?,?,?,'pending')").bind(id,customerId,service.id,operatorId,stamp(date,time)).run();
        await audit(env,user.id,"request_booking","booking_request",id);
        return json({ok:true,pending:true,message:"درخواست رزرو شما برای تأیید مدیر ارسال شد."},201);
      }
      const stmts=entries.map((x,i)=>env.DB.prepare("INSERT INTO appointments(id,customer_id,operator_id,service_id,starts_at,service_slot_key,status,session_number) VALUES(?,?,?,?,?,?,'booked',?)").bind(x.id,customerId,operatorId,service.id,stamp(x.date,time),service.id+"|"+stamp(x.date,time),i+1));
      await env.DB.batch(stmts);await audit(env,user.id,"create","appointment",entries[0].id,"sessions="+count);
      return json({ok:true,created:entries.length},201);
    }
    const appointmentMatch=p.match(/^\/api\/appointments\/([^/]+)$/);
    if(appointmentMatch&&req.method==="PATCH"){
      const id=appointmentMatch[1],a=await env.DB.prepare("SELECT * FROM appointments WHERE id=?").bind(id).first();if(!a)return json({error:"نوبت پیدا نشد."},404);
      if(user.role!=="manager")return json({error:"اپراتور فقط اجازه مشاهده نوبت‌های خدمات خود را دارد."},403);
      if(a.status!=="booked")return json({error:"فقط نوبت رزروشده قابل ویرایش یا لغو است."},409);
      const b=await bodyOf(req);
      if(b.cancel){
        if(b.scope==="all"){
          await env.DB.prepare("UPDATE appointments SET status='cancelled' WHERE customer_id=? AND service_id=? AND starts_at>=? AND status='booked'").bind(a.customer_id,a.service_id,a.starts_at).run();
          await audit(env,user.id,"cancel_all","appointment",id,b.reason||"");
        }else{
          await env.DB.prepare("UPDATE appointments SET status='cancelled' WHERE id=?").bind(id).run();await audit(env,user.id,"cancel","appointment",id,b.reason||"");
        }
        return json({ok:true});
      }
      const targetDate=dateOf(b.startsAt),targetTime=timeOf(b.startsAt),newOp=a.operator_id;
      if(!validSlot(targetDate,targetTime))return json({error:"زمان انتخابی مجاز نیست."},400);
      const wallMinutes=(date,time)=>Math.floor(Date.parse(date+"T"+time+":00Z")/60000),fromMinutes=value=>{const d=new Date(value*60000);return {date:d.toISOString().slice(0,10),time:d.toISOString().slice(11,16)}};
      const delta=wallMinutes(targetDate,targetTime)-wallMinutes(dateOf(a.starts_at),timeOf(a.starts_at));
      const updates=[{id,date:targetDate,time:targetTime,op:newOp}],movingIds=new Set([id]);
      if(b.futureMode==="sync"){
        const future=(await env.DB.prepare("SELECT id,starts_at FROM appointments WHERE customer_id=? AND service_id=? AND starts_at>? AND status='booked' ORDER BY starts_at").bind(a.customer_id,a.service_id,a.starts_at).all()).results;
        for(const f of future){const shifted=fromMinutes(wallMinutes(dateOf(f.starts_at),timeOf(f.starts_at))+delta);if(!validSlot(shifted.date,shifted.time))return json({error:"با این جابه‌جایی، یکی از نوبت‌های بعدی خارج از روزها یا ساعت کاری مجاز قرار می‌گیرد. زمان دیگری انتخاب کنید یا فقط همین نوبت را تغییر دهید."},409);updates.push({id:f.id,date:shifted.date,time:shifted.time,op:newOp});movingIds.add(f.id)}
      }
      const targetKeys=new Set();
      for(const item of updates){
        const key=stamp(item.date,item.time);if(targetKeys.has(key))return json({error:"زمان‌بندی جدید باعث تداخل بین نوبت‌های همین دوره می‌شود. زمان دیگری انتخاب کنید."},409);targetKeys.add(key);
        const occupied=(await env.DB.prepare("SELECT a.id,c.first_name,c.last_name FROM appointments a LEFT JOIN customers c ON c.id=a.customer_id WHERE a.service_id=? AND a.starts_at=? AND a.status='booked'").bind(a.service_id,key).all()).results.find(x=>!movingIds.has(x.id));
        if(occupied)return json({error:"زمان انتخابی با نوبت مراجعه‌کننده دیگری تداخل دارد.",conflict:{customerName:(occupied.first_name||occupied.last_name?((occupied.first_name||"")+" "+(occupied.last_name||"")).trim():"مراجعه‌کننده دیگر"),startsAt:key}},409);
      }
      const stmts=updates.map(x=>env.DB.prepare("UPDATE appointments SET starts_at=?,operator_id=?,service_slot_key=? WHERE id=?").bind(stamp(x.date,x.time),x.op,a.service_id+"|"+stamp(x.date,x.time),x.id));await env.DB.batch(stmts);await audit(env,user.id,"reschedule","appointment",id,b.futureMode||"fixed");return json({ok:true,updated:updates.length});
    }
    if(p==="/api/booking-requests"&&req.method==="GET"){
      if(user.role!=="customer")return json({error:"دسترسی ندارید."},403);
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
      const c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(user.id).first();
      const requests=c?(await env.DB.prepare("SELECT r.*,s.name service_name FROM booking_requests r JOIN services s ON s.id=r.service_id WHERE r.customer_id=? ORDER BY r.created_at DESC LIMIT 20").bind(c.id).all()).results:[];
      return json({requests});
    }
    if(p==="/api/requests"&&req.method==="GET"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const requests=(await env.DB.prepare("SELECT r.*,c.first_name customer_first,c.last_name customer_last,c.phone,s.name service_name,a.starts_at current_starts_at,u.first_name operator_first,u.last_name operator_last,'change' kind FROM appointment_requests r JOIN customers c ON c.id=r.customer_id JOIN appointments a ON a.id=r.appointment_id JOIN services s ON s.id=a.service_id LEFT JOIN users u ON u.id=a.operator_id WHERE r.status='pending' ORDER BY r.created_at DESC LIMIT 200").all()).results;
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
      const bookings=(await env.DB.prepare("SELECT r.*,c.first_name customer_first,c.last_name customer_last,c.phone,s.name service_name,r.starts_at current_starts_at,u.first_name operator_first,u.last_name operator_last,'booking' kind,'booking' request_type FROM booking_requests r JOIN customers c ON c.id=r.customer_id JOIN services s ON s.id=r.service_id JOIN users u ON u.id=r.operator_id WHERE r.status='pending' ORDER BY r.created_at DESC LIMIT 200").all()).results;
      return json({requests:[...requests,...bookings].sort((a,b)=>(a.status==='pending'?0:1)-(b.status==='pending'?0:1)||String(b.created_at).localeCompare(String(a.created_at))).slice(0,200)});
    }
    if(p==="/api/requests"&&req.method==="POST"){
      if(user.role!=="customer")return json({error:"این عملیات فقط برای حساب مشتری است."},403);
      const b=await bodyOf(req),c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(user.id).first();if(!c)return json({error:"پرونده مشتری متصل نیست."},404);
      const a=await env.DB.prepare("SELECT * FROM appointments WHERE id=? AND customer_id=? AND status='booked'").bind(b.appointmentId,c.id).first();if(!a)return json({error:"نوبت معتبر نیست."},404);
      const current=await env.DB.prepare("SELECT id FROM appointments WHERE customer_id=? AND service_id=? AND status='booked' AND starts_at>=? ORDER BY starts_at LIMIT 1").bind(c.id,a.service_id,stamp(tehranDate(),"00:00")).first();if(!current||current.id!==a.id)return json({error:"فقط نوبت جاری قابل تغییر است."},400);
      if(!["reschedule","cancel"].includes(b.requestType))return json({error:"نوع درخواست نامعتبر است."},400);
      if(b.requestType==="reschedule"){
        const d=dateOf(b.requestedStartsAt),t=timeOf(b.requestedStartsAt);if(!validSlot(d,t)||await serviceOccupied(env,a.service_id,d,t))return json({error:"این ساعت برای این خدمت پر است."},409);
      }
      const pending=await env.DB.prepare("SELECT id FROM appointment_requests WHERE appointment_id=? AND status='pending'").bind(a.id).first();if(pending)return json({error:"برای این نوبت یک درخواست در انتظار بررسی دارید."},409);
      const id=uid();await env.DB.prepare("INSERT INTO appointment_requests(id,appointment_id,customer_id,requested_starts_at,request_type,note) VALUES(?,?,?,?,?,?)").bind(id,a.id,c.id,b.requestedStartsAt||null,b.requestType,b.note||null).run();return json({ok:true,id},201);
    }
    const requestMatch=p.match(/^\/api\/requests\/([^/]+)$/);
    if(requestMatch&&req.method==="PATCH"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const id=requestMatch[1],b=await bodyOf(req);if(!["approved","rejected"].includes(b.status))return json({error:"وضعیت نامعتبر است."},400);
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS booking_requests(id TEXT PRIMARY KEY,customer_id TEXT NOT NULL,service_id TEXT NOT NULL,operator_id TEXT NOT NULL,starts_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_by TEXT,reviewed_at TEXT)").run();
      const booking=await env.DB.prepare("SELECT * FROM booking_requests WHERE id=? AND status='pending'").bind(id).first();
      if(booking){
        if(b.status==="approved"){
          const d=dateOf(booking.starts_at),t=timeOf(booking.starts_at);
          if(!validSlot(d,t)||await serviceOccupied(env,booking.service_id,d,t))return json({error:"این ساعت تا زمان بررسی پر شده است؛ درخواست را رد کنید و از مشتری بخواهید زمان دیگری انتخاب کند."},409);
          await env.DB.prepare("INSERT INTO appointments(id,customer_id,operator_id,service_id,starts_at,service_slot_key,status,session_number) VALUES(?,?,?,?,?,?,'booked',1)").bind(uid(),booking.customer_id,booking.operator_id,booking.service_id,booking.starts_at,booking.service_id+"|"+booking.starts_at).run();
        }
        await env.DB.prepare("UPDATE booking_requests SET status=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(b.status,user.id,id).run();
        await audit(env,user.id,"review_booking","booking_request",id,b.status);return json({ok:true});
      }
      const r=await env.DB.prepare("SELECT * FROM appointment_requests WHERE id=? AND status='pending'").bind(id).first();if(!r)return json({error:"درخواست پیدا نشد یا قبلاً بررسی شده."},404);
      if(b.status==="approved"){
        if(r.request_type==="cancel")await env.DB.prepare("UPDATE appointments SET status='cancelled' WHERE id=?").bind(r.appointment_id).run();
        else{const d=dateOf(r.requested_starts_at),t=timeOf(r.requested_starts_at),a=await env.DB.prepare("SELECT * FROM appointments WHERE id=?").bind(r.appointment_id).first();if(!validSlot(d,t)||await serviceOccupied(env,a.service_id,d,t,a.id))return json({error:"این ساعت برای این خدمت دیگر آزاد نیست."},409);await env.DB.prepare("UPDATE appointments SET starts_at=?,service_slot_key=? WHERE id=?").bind(stamp(d,t),a.service_id+"|"+stamp(d,t),a.id).run();}
      }
      await env.DB.prepare("UPDATE appointment_requests SET status=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(b.status,user.id,id).run();await audit(env,user.id,"review_request","appointment_request",id,b.status);return json({ok:true});
    }
    if((p==="/api/reminders/today"||p==="/api/reminders/tomorrow")&&req.method==="GET"){
      if(user.role==="customer"||user.role==="operator")return json({error:"دسترسی ندارید."},403);
      const day=p.endsWith("/today")?tehranDate():plusDays(tehranDate(),1);
      const scope=user.role==="operator"?" AND instr(','||?||',', ','||s.specialty||',')>0":"";
      const nextDay=plusDays(day,1);
      const query="SELECT a.*,c.first_name customer_first,c.last_name customer_last,c.phone customer_phone,s.name service_name,u.first_name operator_first,u.last_name operator_last FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN services s ON s.id=a.service_id LEFT JOIN users u ON u.id=a.operator_id WHERE a.status='booked' AND a.starts_at>=? AND a.starts_at<?"+scope+" ORDER BY a.starts_at";
      const statement=env.DB.prepare(query);
      const appointments=(await (scope?statement.bind(stamp(day,"00:00"),stamp(nextDay,"00:00"),user.specialty):statement.bind(stamp(day,"00:00"),stamp(nextDay,"00:00"))).all()).results;
      return json({appointments,date:day});
    }
    if(p==="/api/settings"&&req.method==="GET")return json({settings:{clinicName:"کلینیک هرمس",timezone:"Asia/Tehran",startTime:"16:00",endTime:"20:00",slotMinutes:30,closedWeekday:5}});
    return json({error:"مسیر درخواستی پیدا نشد."},404);
  }catch(e){const message=String(e?.message||e);console.error("HERMES_API_ERROR",p,e?.stack||e);if(message.includes("service_slot_key"))return json({error:"این ساعت برای این خدمت پر است. ساعت دیگری انتخاب کنید."},409);if(message.includes("appointments.operator_id"))return json({error:"این زمان هم‌زمان رزرو شد. ساعت دیگری انتخاب کنید."},409);if(message.includes("users.username"))return json({error:"این نام کاربری قبلاً استفاده شده است."},409);if(message.includes("customers.user_id"))return json({error:"این حساب قبلاً به یک پرونده مشتری متصل شده است."},409);return json({error:"خطای داخلی سامانه."},500)}
}
const ALLOWED_ORIGIN="https://soulfighter894-prog.github.io";
async function handle(req,env){
  const url=new URL(req.url),origin=req.headers.get("Origin");
  if(url.pathname.startsWith("/api/")){
    if(origin!==ALLOWED_ORIGIN)return new Response("Origin not allowed",{status:403});
    if(req.method==="OPTIONS")return new Response(null,{status:204,headers:{
      "access-control-allow-origin":ALLOWED_ORIGIN,
      "access-control-allow-methods":"GET,POST,PATCH,PUT,DELETE,OPTIONS",
      "access-control-allow-headers":"Authorization,Content-Type",
      "access-control-max-age":"86400",
      "vary":"Origin"
    }});
    const response=await handleApi(req,env),headers=new Headers(response.headers);
    headers.set("access-control-allow-origin",ALLOWED_ORIGIN);
    headers.set("vary","Origin");
    return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
  }
  return handleApi(req,env);
}
export default {fetch:handle};