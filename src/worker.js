const json = (data, status = 200) => new Response(JSON.stringify(data), {status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
const sha = async value => hex(await crypto.subtle.digest("SHA-256",enc.encode(value)));
async function derive(password,salt){
  const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode(salt),iterations:100000,hash:"SHA-256"},key,256));
}
const cookie = req => (req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("hermes_session="))?.slice(15)||"";
async function currentUser(req,env){
  const token=cookie(req); if(!token)return null;
  return await env.DB.prepare("SELECT u.id,u.first_name,u.last_name,u.username,u.role,u.specialty,u.phone FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1").bind(await sha(token),new Date().toISOString()).first();
}
const bodyOf = req => req.json();
const tehranDate = () => new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Tehran",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date());
const plusDays = (date,n) => {const d=new Date(date+"T12:00:00Z");d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10)};
const dateOf = s => String(s||"").slice(0,10);
const timeOf = s => String(s||"").slice(11,16);
const stamp = (date,time) => date+"T"+time+":00+03:30";
const isFriday = date => new Date(date+"T12:00:00Z").getUTCDay()===5;
const validSlot = (date,time) => /^\d{4}-\d{2}-\d{2}$/.test(date)&&date>=tehranDate()&&/^([01]\d|2[0-3]):[0-5]\d$/.test(time)&&!isFriday(date)&&Number(time.slice(0,2))>=16&&Number(time.slice(0,2))<20&&["00","30"].includes(time.slice(3,5));
const audit = (env,actor,action,type,id,details="") => env.DB.prepare("INSERT INTO audit_log(id,actor_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?,?)").bind(uid(),actor,action,type,id,details);
async function occupied(env,operatorId,date,time,exceptId){
  let q="SELECT id FROM appointments WHERE operator_id=? AND starts_at=? AND status='booked'";
  const args=[operatorId,stamp(date,time)];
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
async function handle(req,env){
  const url=new URL(req.url),p=url.pathname;
  if(!p.startsWith("/api/"))return env.ASSETS.fetch(req);
  if(req.method==="OPTIONS")return new Response(null,{status:204,headers:{"access-control-allow-origin":url.origin,"access-control-allow-credentials":"true","access-control-allow-headers":"content-type","access-control-allow-methods":"GET,POST,PATCH,PUT,OPTIONS"}});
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
      const b=await bodyOf(req),u=await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1").bind(b.username||"").first();
      if(!u||await derive(b.password||"",u.password_salt)!==u.password_hash)return json({error:"نام کاربری یا رمز عبور اشتباه است."},401);
      const token=uid()+uid(),expires=new Date(Date.now()+7*86400000).toISOString();
      await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await sha(token),u.id,expires).run();
      return new Response(JSON.stringify({ok:true,user:{id:u.id,firstName:u.first_name,lastName:u.last_name,role:u.role}}),{headers:{"content-type":"application/json","cache-control":"no-store","set-cookie":"hermes_session="+token+"; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800"}});
    }
    if(p==="/api/auth/logout"&&req.method==="POST"){
      const t=cookie(req);if(t)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(t)).run();
      return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","set-cookie":"hermes_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"}});
    }
    const user=await currentUser(req,env);
    if(p==="/api/auth/me"&&req.method==="GET")return user?json({user}):json({error:"وارد حساب شوید."},401);
    if(!user)return json({error:"برای ادامه وارد شوید."},401);

    if(p==="/api/dashboard"&&req.method==="GET"){
      if(user.role==="customer"){
        const c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(user.id).first();
        const next=c?await env.DB.prepare("SELECT a.*,s.name service_name,u.first_name operator_first,u.last_name operator_last FROM appointments a JOIN services s ON s.id=a.service_id JOIN users u ON u.id=a.operator_id WHERE a.customer_id=? AND a.status='booked' AND a.starts_at>=? ORDER BY a.starts_at LIMIT 1").bind(c.id,stamp(tehranDate(),"00:00")).first():null;
        return json({user,stats:{today:0,customers:0,pending:0},next});
      }
      const today=tehranDate(),tomorrow=plusDays(today,1);
      const scope=user.role==="operator"?" AND s.specialty=?":"",args=user.role==="operator"?[stamp(today,"00:00"),stamp(tomorrow,"00:00"),user.specialty]:[stamp(today,"00:00"),stamp(tomorrow,"00:00")];
      const q=await env.DB.prepare("SELECT COUNT(*) n FROM appointments a JOIN services s ON s.id=a.service_id WHERE a.status='booked' AND a.starts_at>=? AND a.starts_at<?"+scope).bind(...args).first();
      const customers=user.role==="manager"?await env.DB.prepare("SELECT COUNT(*) n FROM customers").first():await env.DB.prepare("SELECT COUNT(DISTINCT a.customer_id) n FROM appointments a JOIN services s ON s.id=a.service_id WHERE s.specialty=?").bind(user.specialty).first();
      const pending=user.role==="manager"?await env.DB.prepare("SELECT COUNT(*) n FROM appointment_requests WHERE status='pending'").first():{n:0};
      return json({user,stats:{today:q.n,customers:customers.n,pending:pending.n}});
    }
    if(p==="/api/services"&&req.method==="GET")return json({services:(await env.DB.prepare("SELECT * FROM services WHERE active=1 ORDER BY name").all()).results});
    if(p==="/api/operators"&&req.method==="GET"){
      const specialty=url.searchParams.get("specialty");
      let q="SELECT id,first_name,last_name,specialty FROM users WHERE role='operator' AND active=1",a=[];
      if(specialty){q+=" AND specialty=?";a.push(specialty)}
      return json({operators:(await env.DB.prepare(q+" ORDER BY first_name").bind(...a).all()).results});
    }
    if(p==="/api/users"&&req.method==="GET"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      return json({users:(await env.DB.prepare("SELECT id,first_name,last_name,username,phone,role,specialty,active,created_at FROM users ORDER BY created_at DESC").all()).results});
    }
    if(p==="/api/users"&&req.method==="POST"){
      if(user.role!=="manager")return json({error:"فقط مدیر می‌تواند حساب بسازد."},403);
      const b=await bodyOf(req);
      if(!["manager","operator","customer"].includes(b.role)||!b.firstName?.trim()||!b.lastName?.trim()||!/^[\p{L}0-9_.-]{3,32}$/u.test(b.username||"")||(b.password||"").length<12)return json({error:"اطلاعات حساب کامل نیست؛ رمز باید حداقل ۱۲ نویسه باشد."},400);
      if(b.role==="operator"&&!["laser","rf","slimming"].includes(b.specialty))return json({error:"تخصص اپراتور را انتخاب کنید."},400);
      const id=uid(),salt=uid(),hash=await derive(b.password,salt);
      await env.DB.prepare("INSERT INTO users(id,first_name,last_name,username,phone,password_hash,password_salt,role,specialty) VALUES(?,?,?,?,?,?,?,?,?)").bind(id,b.firstName.trim(),b.lastName.trim(),b.username,b.phone||null,hash,salt,b.role,b.role==="operator"?b.specialty:null).run();
      if(b.role==="customer")await env.DB.prepare("INSERT INTO customers(id,user_id,first_name,last_name,phone) VALUES(?,?,?,?,?)").bind(uid(),id,b.firstName.trim(),b.lastName.trim(),b.phone||"").run();
      await audit(env,user.id,"create","user",id,b.role);
      return json({ok:true,id},201);
    }
    const userMatch=p.match(/^\/api\/users\/([^/]+)$/);
    if(userMatch&&req.method==="PATCH"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const b=await bodyOf(req),id=userMatch[1];
      if(b.active!==undefined)await env.DB.prepare("UPDATE users SET active=? WHERE id=? AND role<>'manager'").bind(b.active?1:0,id).run();
      if(b.specialty&&["laser","rf","slimming"].includes(b.specialty))await env.DB.prepare("UPDATE users SET specialty=? WHERE id=? AND role='operator'").bind(b.specialty,id).run();
      await audit(env,user.id,"update","user",id,JSON.stringify(b));return json({ok:true});
    }
    if(p==="/api/customers"&&req.method==="GET"){
      let q="SELECT DISTINCT c.* FROM customers c",a=[];
      if(user.role==="operator"){q+=" JOIN appointments a ON a.customer_id=c.id JOIN services s ON s.id=a.service_id WHERE s.specialty=?";a.push(user.specialty)}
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
    if(customerMatch&&req.method==="PATCH"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const b=await bodyOf(req);await env.DB.prepare("UPDATE customers SET first_name=COALESCE(?,first_name),last_name=COALESCE(?,last_name),phone=COALESCE(?,phone),notes=COALESCE(?,notes) WHERE id=?").bind(b.firstName||null,b.lastName||null,b.phone||null,b.notes??null,customerMatch[1]).run();return json({ok:true});
    }
    if(p==="/api/availability/month"&&req.method==="GET"){
      const month=url.searchParams.get("month"),operatorId=url.searchParams.get("operatorId"),serviceId=url.searchParams.get("serviceId");
      if(!/^\d{4}-\d{2}$/.test(month||""))return json({error:"ماه نامعتبر است."},400);
      const service=await env.DB.prepare("SELECT id,specialty FROM services WHERE id=? AND active=1").bind(serviceId||"").first();if(!service)return json({error:"خدمت معتبر نیست."},400);
      let operators;
      if(operatorId){const op=await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='operator' AND active=1 AND specialty=?").bind(operatorId,service.specialty).first();if(!op)return json({error:"اپراتور معتبر نیست."},404);operators=[op]}
      else operators=(await env.DB.prepare("SELECT id FROM users WHERE role='operator' AND active=1 AND specialty=?").bind(service.specialty).all()).results;
      const start=month+"-01",md=new Date(start+"T12:00:00Z");md.setUTCMonth(md.getUTCMonth()+1);const end=md.toISOString().slice(0,10);
      const counts={};
      const rows=(await env.DB.prepare("SELECT starts_at,COUNT(*) n FROM appointments WHERE service_id=? AND starts_at>=? AND starts_at<? AND status='booked' GROUP BY starts_at").bind(service.id,stamp(start,"00:00"),stamp(end,"00:00")).all()).results;
      for(const row of rows){const d=dateOf(row.starts_at);counts[d]=(counts[d]||0)+Number(row.n||0)}
      const capacity=operators.length*8,disabled=[];for(let d=start;d<end;d=plusDays(d,1)){if(isFriday(d)||(d>=tehranDate()&&(!capacity||((counts[d]||0)>=capacity))))disabled.push(d)}
      return json({month,operatorCount:operators.length,disabledDates:disabled,fullDates:Object.keys(counts).filter(d=>capacity>0&&counts[d]>=capacity)});
    }
    if(p==="/api/availability"&&req.method==="GET"){
      const date=url.searchParams.get("date"),operatorId=url.searchParams.get("operatorId"),serviceId=url.searchParams.get("serviceId");
      if(!date||!serviceId)return json({error:"تاریخ و خدمت الزامی است."},400);
      const service=await env.DB.prepare("SELECT id,specialty FROM services WHERE id=? AND active=1").bind(serviceId).first();if(!service)return json({error:"خدمت معتبر نیست."},400);
      let operators;
      if(operatorId){const op=await env.DB.prepare("SELECT id FROM users WHERE id=? AND role='operator' AND active=1 AND specialty=?").bind(operatorId,service.specialty).first();if(!op)return json({error:"اپراتور معتبر نیست."},404);operators=[op]}
      else operators=(await env.DB.prepare("SELECT id FROM users WHERE role='operator' AND active=1 AND specialty=?").bind(service.specialty).all()).results;
      const ids=operators.map(x=>x.id),busyByOperator={},serviceBookings={};
      if(ids.length){const marks=ids.map(()=>"?").join(",");const rows=(await env.DB.prepare("SELECT operator_id,starts_at FROM appointments WHERE operator_id IN ("+marks+") AND starts_at>=? AND starts_at<? AND status='booked'").bind(...ids,stamp(date,"00:00"),stamp(plusDays(date,1),"00:00")).all()).results;for(const row of rows){(busyByOperator[row.operator_id]??=new Set()).add(timeOf(row.starts_at))}}
      const serviceRows=(await env.DB.prepare("SELECT starts_at,COUNT(*) n FROM appointments WHERE service_id=? AND starts_at>=? AND starts_at<? AND status='booked' GROUP BY starts_at").bind(service.id,stamp(date,"00:00"),stamp(plusDays(date,1),"00:00")).all()).results;
      for(const row of serviceRows)serviceBookings[timeOf(row.starts_at)]=Number(row.n||0);
      const slots=[];for(let h=16;h<20;h++)for(let m of [0,30]){const t=String(h).padStart(2,"0")+":"+String(m).padStart(2,"0");slots.push({time:t,available:!isFriday(date)&&Number(serviceBookings[t]||0)<operators.length&&operators.some(op=>!busyByOperator[op.id]?.has(t))})}
      return json({date,operatorCount:operators.length,closed:isFriday(date),slots});
    }
    if(p==="/api/appointments"&&req.method==="GET"){
      let q="SELECT a.*,c.first_name customer_first,c.last_name customer_last,c.phone customer_phone,s.name service_name,s.specialty,u.first_name operator_first,u.last_name operator_last FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN services s ON s.id=a.service_id JOIN users u ON u.id=a.operator_id WHERE 1=1",a=[];
      const from=url.searchParams.get("from"),to=url.searchParams.get("to");
      if(from){q+=" AND a.starts_at>=?";a.push(from)}
      if(to){q+=" AND a.starts_at<?";a.push(to)}
      if(user.role==="operator"){q+=" AND s.specialty=?";a.push(user.specialty)}
      if(user.role==="customer"){q+=" AND a.customer_id IN (SELECT id FROM customers WHERE user_id=?)";a.push(user.id)}
      const status=url.searchParams.get("status");if(status){q+=" AND a.status=?";a.push(status)}
      const customerId=url.searchParams.get("customerId");if(customerId&&user.role!=="customer"){q+=" AND a.customer_id=?";a.push(customerId)}
      q+=" ORDER BY a.starts_at LIMIT 500";
      return json({appointments:(await env.DB.prepare(q).bind(...a).all()).results});
    }
    if(p==="/api/appointments"&&req.method==="POST"){
      if(user.role!=="manager")return json({error:"فقط مدیر می‌تواند نوبت جدید ثبت کند."},403);
      const b=await bodyOf(req),service=await env.DB.prepare("SELECT * FROM services WHERE id=? AND active=1").bind(b.serviceId).first();
      if(!service)return json({error:"خدمت معتبر نیست."},400);
      if(!await canSeeCustomer(env,user,b.customerId))return json({error:"دسترسی به پرونده مراجعه‌کننده ندارید."},403);
      const count=Math.max(1,Math.min(30,Number(b.sessionCount)||1)),date=dateOf(b.startsAt),time=timeOf(b.startsAt);
      if(!validSlot(date,time))return json({error:"زمان نوبت باید شنبه تا پنجشنبه بین ۱۶ تا ۲۰ و در بازه نیم‌ساعته باشد."},400);
      let candidates;
      if(user.role==="operator")candidates= [{id:user.id,specialty:service.specialty}];
      else if(b.operatorId){const chosen=await env.DB.prepare("SELECT id,specialty FROM users WHERE id=? AND role='operator' AND active=1").bind(b.operatorId).first();candidates=chosen?[chosen]:[]}
      else candidates=(await env.DB.prepare("SELECT id,specialty FROM users WHERE role='operator' AND active=1 AND specialty=? ORDER BY first_name,last_name").bind(service.specialty).all()).results;
      candidates=candidates.filter(x=>x.specialty===service.specialty);
      const entriesByCandidate=[];
      for(const candidate of candidates){const entries=[];let free=true;for(let i=0;i<count;i++){const d=plusDays(date,i*service.interval_days);if(!validSlot(d,time)||await occupied(env,candidate.id,d,time)){free=false;break}entries.push({id:uid(),date:d})}if(free){entriesByCandidate.push({operator:candidate,entries});break}}
      if(!entriesByCandidate.length)return json({error:"برای این ساعت اپراتور آزادی برای تمام جلسات دوره وجود ندارد. ساعت دیگری انتخاب کنید."},409);
      const op=entriesByCandidate[0].operator,entries=entriesByCandidate[0].entries
      const stmts=entries.map((x,i)=>env.DB.prepare("INSERT INTO appointments(id,customer_id,operator_id,service_id,starts_at,status,session_number) VALUES(?,?,?,?,?,'booked',?)").bind(x.id,b.customerId,op.id,service.id,stamp(x.date,time),i+1));
      await env.DB.batch(stmts);await audit(env,user.id,"create","appointment",entries[0].id,"sessions="+count);
      return json({ok:true,created:entries.length},201);
    }
    const appointmentMatch=p.match(/^\/api\/appointments\/([^/]+)$/);
    if(appointmentMatch&&req.method==="PATCH"){
      const id=appointmentMatch[1],a=await env.DB.prepare("SELECT * FROM appointments WHERE id=?").bind(id).first();if(!a)return json({error:"نوبت پیدا نشد."},404);
      if(user.role==="operator"){
        const ownedService=await env.DB.prepare("SELECT specialty FROM services WHERE id=?").bind(a.service_id).first();
        if(!ownedService||ownedService.specialty!==user.specialty)return json({error:"دسترسی ندارید."},403);
        if(a.status!=="booked")return json({error:"فقط نوبت رزروشده قابل تغییر وضعیت است."},409);
        const b=await bodyOf(req);if(!["completed","no_show"].includes(b.status))return json({error:"وضعیت نامعتبر است."},400);
        await env.DB.prepare("UPDATE appointments SET status=? WHERE id=?").bind(b.status,id).run();await audit(env,user.id,"status","appointment",id,b.status);return json({ok:true});
      }
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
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
      const targetDate=dateOf(b.startsAt),targetTime=timeOf(b.startsAt),newOp=b.operatorId||a.operator_id;
      if(!validSlot(targetDate,targetTime))return json({error:"زمان انتخابی مجاز نیست."},400);
      if(await occupied(env,newOp,targetDate,targetTime,id))return json({error:"این ساعت قبلاً رزرو شده است."},409);
      const targetOperator=await env.DB.prepare("SELECT specialty FROM users WHERE id=? AND role='operator' AND active=1").bind(newOp).first();const serviceCheck=await env.DB.prepare("SELECT specialty FROM services WHERE id=?").bind(a.service_id).first();if(!targetOperator||targetOperator.specialty!==serviceCheck.specialty)return json({error:"اپراتور با تخصص این خدمت هماهنگ نیست."},400);const delta=Math.round((new Date(targetDate+"T12:00:00Z")-new Date(dateOf(a.starts_at)+"T12:00:00Z"))/86400000);
      const updates=[{id,date:targetDate,time:targetTime,op:newOp}];
      if(b.futureMode==="sync"){
        const future=(await env.DB.prepare("SELECT id,starts_at FROM appointments WHERE customer_id=? AND service_id=? AND starts_at>? AND status='booked' ORDER BY starts_at").bind(a.customer_id,a.service_id,a.starts_at).all()).results;
        for(const f of future){const d=plusDays(dateOf(f.starts_at),delta),t=timeOf(f.starts_at);if(!validSlot(d,t)||await occupied(env,newOp,d,t,f.id))return json({error:"هماهنگ‌سازی جلسات آینده به دلیل تداخل زمان ممکن نیست. جلسات را جداگانه تنظیم کنید."},409);updates.push({id:f.id,date:d,time:t,op:newOp})}
      }
      const stmts=updates.map(x=>env.DB.prepare("UPDATE appointments SET starts_at=?,operator_id=? WHERE id=?").bind(stamp(x.date,x.time),x.op,x.id));await env.DB.batch(stmts);await audit(env,user.id,"reschedule","appointment",id,b.futureMode||"fixed");return json({ok:true,updated:updates.length});
    }
    if(p==="/api/requests"&&req.method==="GET"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const requests=(await env.DB.prepare("SELECT r.*,c.first_name customer_first,c.last_name customer_last,c.phone,s.name service_name,a.starts_at current_starts_at,u.first_name operator_first,u.last_name operator_last FROM appointment_requests r JOIN customers c ON c.id=r.customer_id JOIN appointments a ON a.id=r.appointment_id JOIN services s ON s.id=a.service_id JOIN users u ON u.id=a.operator_id ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END,r.created_at DESC LIMIT 200").all()).results;return json({requests});
    }
    if(p==="/api/requests"&&req.method==="POST"){
      if(user.role!=="customer")return json({error:"این عملیات فقط برای حساب مشتری است."},403);
      const b=await bodyOf(req),c=await env.DB.prepare("SELECT id FROM customers WHERE user_id=?").bind(user.id).first();if(!c)return json({error:"پرونده مشتری متصل نیست."},404);
      const a=await env.DB.prepare("SELECT * FROM appointments WHERE id=? AND customer_id=? AND status='booked'").bind(b.appointmentId,c.id).first();if(!a)return json({error:"نوبت معتبر نیست."},404);
      const current=await env.DB.prepare("SELECT id FROM appointments WHERE customer_id=? AND service_id=? AND status='booked' AND starts_at>=? ORDER BY starts_at LIMIT 1").bind(c.id,a.service_id,stamp(tehranDate(),"00:00")).first();if(!current||current.id!==a.id)return json({error:"فقط نوبت جاری قابل تغییر است."},400);
      if(!["reschedule","cancel"].includes(b.requestType))return json({error:"نوع درخواست نامعتبر است."},400);
      if(b.requestType==="reschedule"){
        const d=dateOf(b.requestedStartsAt),t=timeOf(b.requestedStartsAt);if(!validSlot(d,t)||await occupied(env,a.operator_id,d,t))return json({error:"زمان انتخابی آزاد نیست."},409);
      }
      const pending=await env.DB.prepare("SELECT id FROM appointment_requests WHERE appointment_id=? AND status='pending'").bind(a.id).first();if(pending)return json({error:"برای این نوبت یک درخواست در انتظار بررسی دارید."},409);
      const id=uid();await env.DB.prepare("INSERT INTO appointment_requests(id,appointment_id,customer_id,requested_starts_at,request_type,note) VALUES(?,?,?,?,?,?)").bind(id,a.id,c.id,b.requestedStartsAt||null,b.requestType,b.note||null).run();return json({ok:true,id},201);
    }
    const requestMatch=p.match(/^\/api\/requests\/([^/]+)$/);
    if(requestMatch&&req.method==="PATCH"){
      if(user.role!=="manager")return json({error:"دسترسی ندارید."},403);
      const id=requestMatch[1],b=await bodyOf(req),r=await env.DB.prepare("SELECT * FROM appointment_requests WHERE id=? AND status='pending'").bind(id).first();if(!r)return json({error:"درخواست پیدا نشد یا قبلاً بررسی شده."},404);
      if(!["approved","rejected"].includes(b.status))return json({error:"وضعیت نامعتبر است."},400);
      if(b.status==="approved"){
        if(r.request_type==="cancel")await env.DB.prepare("UPDATE appointments SET status='cancelled' WHERE id=?").bind(r.appointment_id).run();
        else{
          const d=dateOf(r.requested_starts_at),t=timeOf(r.requested_starts_at),a=await env.DB.prepare("SELECT * FROM appointments WHERE id=?").bind(r.appointment_id).first();
          if(!validSlot(d,t)||await occupied(env,a.operator_id,d,t,a.id))return json({error:"زمان درخواستی دیگر آزاد نیست."},409);
          await env.DB.prepare("UPDATE appointments SET starts_at=? WHERE id=?").bind(stamp(d,t),a.id).run();
        }
      }
      await env.DB.prepare("UPDATE appointment_requests SET status=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(b.status,user.id,id).run();await audit(env,user.id,"review_request","appointment_request",id,b.status);return json({ok:true});
    }
    if(p==="/api/reminders/tomorrow"&&req.method==="GET"){
      if(user.role==="customer")return json({appointments:[]});
      const tomorrow=plusDays(tehranDate(),1),scope=user.role==="operator"?" AND s.specialty=?":"",args=scope?[stamp(tomorrow,"00:00"),stamp(plusDays(tomorrow,1),"00:00"),user.specialty]:[stamp(tomorrow,"00:00"),stamp(plusDays(tomorrow,1),"00:00")];
      const appointments=(await env.DB.prepare("SELECT a.*,c.first_name customer_first,c.last_name customer_last,c.phone customer_phone,s.name service_name,u.first_name operator_first,u.last_name operator_last FROM appointments a JOIN customers c ON c.id=a.customer_id JOIN services s ON s.id=a.service_id JOIN users u ON u.id=a.operator_id WHERE a.status='booked' AND a.starts_at>=? AND a.starts_at<?"+scope+" ORDER BY a.starts_at").bind(...args).all()).results;return json({appointments,date:tomorrow});
    }
    if(p==="/api/settings"&&req.method==="GET")return json({settings:{clinicName:"کلینیک هرمس",timezone:"Asia/Tehran",startTime:"16:00",endTime:"20:00",slotMinutes:30,closedWeekday:5}});
    return json({error:"مسیر درخواستی پیدا نشد."},404);
  }catch(e){const message=String(e?.message||e);console.error("HERMES_API_ERROR",p,e?.stack||e);if(message.includes("appointments.operator_id"))return json({error:"این زمان هم‌زمان رزرو شد. ساعت دیگری انتخاب کنید."},409);if(message.includes("users.username"))return json({error:"این نام کاربری قبلاً استفاده شده است."},409);if(message.includes("customers.user_id"))return json({error:"این حساب قبلاً به یک پرونده مشتری متصل شده است."},409);return json({error:"خطای داخلی سامانه."},500)}
}
export default {fetch:handle};