-- OBLIVIO OMNIS 3.5 - CC:Tweaked Command Computer
local path='omnis.db'
local db={targets={},range=256000,origin=nil}
if fs.exists(path) then local f=fs.open(path,'r'); local d=textutils.unserialize(f.readAll()); f.close(); if type(d)=='table' and type(d.targets)=='table' then db=d end end
local function save() local f=fs.open(path..'.tmp','w'); f.write(textutils.serialize(db)); f.close(); if fs.exists(path) then fs.delete(path) end; fs.move(path..'.tmp',path) end
local physical=peripheral.find('monitor'); if not physical then error('OMNIS: connect a monitor') end
physical.setTextScale(0.5)
local mon=physical
if not commands then error('OMNIS requires Command Computer') end
local bx,by,bz=commands.getBlockPosition(); db.origin=db.origin or {x=bx,y=by,z=bz}; db.range=math.max(256000,tonumber(db.range) or 256000)

-- Native DirectGPU renderer, explicitly bound to this monitor only.
local gpu,id,info
local gpuError='Not bound'
if not db.gpu and db.gpuDisabled~=true then db.gpu={side='left',id=0,width=2624,height=810} end
local buffer,px,py,fg,bg={},1,1,colors.white,colors.black
local palette={[colors.black]={8,9,12},[colors.white]={232,235,239},[colors.red]={235,48,62},[colors.gray]={75,48,55},[colors.lightGray]={157,163,174},[colors.orange]={245,155,62},[colors.lime]={83,224,144}}
local function rgb(c) return table.unpack(palette[c] or palette[colors.white]) end
local creating=false
local function bind()
 if creating then return end
 gpu=nil; mon=physical
 if not db.gpu then gpuError='Not bound'; return end
 local c=db.gpu; local g=peripheral.wrap(c.side)
 if not g then gpuError='GPU missing'; return end
 creating=true
 local ok,chosen,details=pcall(function()
  local function scan()
   for _,i in ipairs(g.listDisplays()) do
    local d=g.getDisplayInfo(i)
    if type(d)=='table' and tonumber(d.x)==-13336 and tonumber(d.y)==-42 and tonumber(d.z)==-13932 and tonumber(d.width)==8 and tonumber(d.height)==5 then return i,d end
   end
  end
  local i,d=scan()
  if d then return i,d end
  local made,result=pcall(g.createDisplayWithResolution,-13336,-42,-13932,'south',8,5,2)
  sleep(1)
  i,d=scan()
  if d then return i,d end
  if not made or type(result)~='number' then
   local fallback,err=pcall(g.createDisplayAt,-13336,-42,-13932,'south',8,5)
   if not fallback then error('Create: '..tostring(result)..' / fallback: '..tostring(err)) end
   sleep(1)
  end
  return scan()
 end)
 creating=false
 if not ok then gpuError='BIND API: '..tostring(chosen); return end
 if not details then gpuError='Waiting for display registration'; return end
 if db.gpu~=c then return end
 c.id=chosen; c.width=tonumber(details.pixelWidth) or c.width; c.height=tonumber(details.pixelHeight) or c.height
 gpu,id,info=g,chosen,details; gpuError=nil; save()
end
local virtual={}
function virtual.getSize() return physical.getSize() end
function virtual.setCursorPos(x,y) px,py=x,y end
function virtual.setTextColor(c) fg=c end
function virtual.setBackgroundColor(c) bg=c end
function virtual.clear() buffer={} end
function virtual.write(s) local w,h=virtual.getSize(); if py<1 or py>h then return end; buffer[py]=buffer[py] or {}; for j=1,#s do local x=px+j-1; if x>=1 and x<=w then buffer[py][x]={s:sub(j,j),fg,bg} end end end
local function flush()
 if not gpu then return end
 local w,h=virtual.getSize(); local W,H=db.gpu.width,db.gpu.height
 local cw,ch=W/w,H/h
 gpu.clear(id,8,9,12)
 for y,row in pairs(buffer) do
  local x=1
  while x<=w do
   local a=row[x]; if not a then x=x+1 else
    local z=x; local txt=a[1]; while z<w and row[z+1] and row[z+1][2]==a[2] and row[z+1][3]==a[3] do z=z+1; txt=txt..row[z][1] end
    local xx,yy=math.floor((x-1)*cw),math.floor((y-1)*ch)
    if a[3]~=colors.black then gpu.fillRect(id,xx,yy,math.max(1,math.floor(z*cw)-xx),math.max(1,math.floor(ch)),rgb(a[3])) end
    if txt:find('%S') then local r,g,b=rgb(a[2]); gpu.drawText(id,txt,xx,yy,r,g,b,'DejaVu Sans Mono',math.max(5,math.floor(math.min(ch*.85,cw*1.55))),'plain') end
    x=z+1
   end
  end
 end
 gpu.updateDisplay(id)
end
-- Initial binding deferred to render worker after peripherals settle.

local trails,events={},db.events or {}; db.events=events; local follow=false; local tab='RADAR'; local selected=1; local page=1; local phase=0; local hits={}; local runtime={}
local function displayName(t) return t.alias and t.alias~='' and t.alias or t.name end
local function query(name,key)
 local ok,lines=commands.exec('data get entity '..name..' '..key)
 if ok and lines and lines[1] then return lines[1] end
end
local function poll()
 while true do
  for _,t in ipairs(db.targets) do
   local s=query(t.name,'Pos'); local a,b,c
   if s then a,b,c=s:match('%[([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?%]') end
   a,b,c=tonumber(a),tonumber(b),tonumber(c)
   local r=runtime[t.name] or {}; runtime[t.name]=r; local was=r.online; local oldDim=t.last and t.last.dim
   if a and b and c then
    local dim=query(t.name,'Dimension'); dim=dim and dim:match('"([^"]+)"') or 'unknown'
    local now=os.epoch('utc'); local old=t.last
    r.speed=0
    if r.online and old and old.dim==dim and now>old.time then r.speed=math.sqrt((a-old.x)^2+(b-old.y)^2+(c-old.z)^2)*1000/(now-old.time) end
    t.last={x=a,y=b,z=c,dim=dim,time=now}; r.online=true
   local tr=trails[t.name] or {}; trails[t.name]=tr
    if not old or old.dim~=dim or math.abs(a-old.x)+math.abs(c-old.z)>0.3 then tr[#tr+1]=t.last; if #tr>40 then table.remove(tr,1) end end
   else r.online=false end
   if was~=r.online or (r.online and oldDim and oldDim~=t.last.dim) then events[#events+1]={name=t.name,status=r.online and (was and 'DIMENSION CHANGE' or 'ACQUIRED') or 'LOST',time=os.epoch('utc')}; if #events>80 then table.remove(events,1) end end
  end
  sleep(0.5)
 end
end
local function draw()
 local w,h=mon.getSize(); local split=math.floor(w*0.65); local cx=math.floor(split/2); local cy=math.floor((h+3)/2); local ry=math.max(2,math.floor((h-8)/2)); local rx=math.min(cx-3,ry*2); local range=db.range
 mon.setBackgroundColor(colors.black); mon.clear(); hits={}
 local function put(x,y,s,c,bg) x,y=math.floor(x),math.floor(y); if x<1 or y<1 or x>w or y>h then return end; mon.setCursorPos(x,y); mon.setTextColor(c or colors.white); mon.setBackgroundColor(bg or colors.black); mon.write(tostring(s):sub(1,w-x+1)) end
 local function button(x,y,s,fn) put(x,y,s,colors.white,colors.red); hits[#hits+1]={x=x,y=y,n=#s,fn=fn} end
 put(2,1,'OBLIVIO // OMNIS',colors.red); put(2,2,'STRATEGIC INTELLIGENCE / LIVE',colors.lightGray)
 for j=1,4 do for i=0,95 do local a=i*math.pi/48; put(cx+math.cos(a)*rx*j/4,cy+math.sin(a)*ry*j/4,'.',colors.gray) end end
 for i=-rx,rx do put(cx+i,cy,'-',colors.gray) end; for i=-ry,ry do put(cx,cy+i,'|',colors.gray) end
 for j=1,ry*2 do local a=phase; put(cx+math.cos(a)*rx*j/(ry*2),cy+math.sin(a)*ry*j/(ry*2),'.',colors.red) end
 put(cx,cy,'+',colors.white); put(cx,cy-ry-1,'N',colors.lightGray); put(cx,cy+ry+1,'S',colors.lightGray)
 for i,t in ipairs(db.targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online and p.dim==(db.dimension or 'minecraft:overworld') then local dx,dz=(p.x-db.origin.x)/range,(p.z-db.origin.z)/range; local d=math.sqrt(dx*dx+dz*dz); if d>1 then dx,dz=dx/d,dz/d end; put(cx+dx*rx,cy+dz*ry,i==selected and 'X' or '*',d>1 and colors.orange or colors.red) end end
 local sx=split+2; put(sx,3,'REGISTERED TARGETS',colors.red); local rows=math.max(1,h-16); local first=(page-1)*rows+1
 for j=0,rows-1 do local i=first+j; local t=db.targets[i]; if t then local r=runtime[t.name]; local y=5+j; put(sx,y,(i==selected and '> ' or '  ')..t.name, r and r.online and colors.white or colors.gray); hits[#hits+1]={x=sx,y=y,n=w-sx+1,fn=function() selected=i end} end end
 local y=h-10; local t=db.targets[selected]; if t then local p=t.last; local r=runtime[t.name]; put(sx,y,t.name,colors.red); put(sx,y+1,r and r.online and 'TRACKING' or 'NO SIGNAL',r and r.online and colors.lime or colors.orange); if p then put(sx,y+2,('X %.1f'):format(p.x)); put(sx,y+3,('Y %.1f'):format(p.y)); put(sx,y+4,('Z %.1f'):format(p.z)); put(sx,y+5,p.dim,colors.lightGray); put(sx,y+6,('SPEED %.1f b/s'):format(r and r.online and r.speed or 0)); end end
 button(2,h-1,' ZOOM + ',function() db.range=math.max(256000,db.range/2); save() end); button(12,h-1,' ZOOM - ',function() db.range=math.min(33554432,db.range*2); save() end); button(sx,h-2,' PREV ',function() page=math.max(1,page-1) end); button(sx+8,h-2,' NEXT ',function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end); put(23,h-1,'RANGE '..range..'b',colors.lightGray)
end
local logo={{19,0,3},{20,1,2},{19,2,3},{18,3,4},{17,4,8},{16,5,9},{15,6,11},{14,7,8},{24,7,2},{14,8,8},{23,8,5},{13,9,9},{23,9,6},{13,10,9},{23,10,6},{13,11,9},{24,11,5},{13,12,4},{18,12,4},{25,12,4},{13,13,4},{18,13,4},{25,13,4},{13,14,4},{18,14,4},{25,14,4},{13,15,4},{18,15,4},{25,15,4},{8,16,3},{13,16,4},{18,16,4},{25,16,4},{31,16,3},{8,17,3},{13,17,4},{18,17,4},{25,17,4},{31,17,3},{7,18,4},{13,18,4},{18,18,4},{25,18,4},{31,18,4},{6,19,5},{13,19,4},{18,19,4},{25,19,4},{31,19,5},{5,20,6},{13,20,4},{18,20,4},{25,20,4},{31,20,6},{4,21,7},{13,21,4},{20,21,2},{25,21,4},{31,21,7},{133,21,3},{141,21,3},{4,22,7},{13,22,4},{20,22,2},{25,22,4},{31,22,7},{133,22,4},{140,22,4},{4,23,7},{13,23,4},{20,23,2},{25,23,4},{31,23,7},{133,23,4},{140,23,4},{4,24,7},{13,24,4},{19,24,3},{25,24,4},{31,24,7},{133,24,4},{140,24,3},{3,25,8},{13,25,4},{19,25,4},{25,25,4},{31,25,7},{134,25,3},{139,25,3},{2,26,6},{9,26,1},{13,26,16},{31,26,2},{34,26,4},{135,26,2},{139,26,3},{3,27,5},{13,27,16},{34,27,4},{57,27,4},{135,27,7},{4,28,4},{13,28,16},{34,28,4},{55,28,9},{70,28,9},{83,28,6},{96,28,12},{116,28,11},{134,28,9},{3,29,5},{12,29,18},{34,29,4},{52,29,15},{70,29,10},{84,29,6},{96,29,12},{116,29,12},{132,29,13},{3,30,5},{11,30,6},{19,30,3},{23,30,8},{34,30,4},{51,30,6},{62,30,5},{70,30,5},{76,30,5},{85,30,3},{98,30,3},{103,30,6},{116,30,4},{123,30,4},{131,30,6},{138,30,8},{3,31,5},{9,31,8},{20,31,2},{24,31,8},{34,31,4},{51,31,5},{63,31,5},{71,31,4},{76,31,5},{85,31,3},{98,31,3},{104,31,5},{116,31,4},{123,31,4},{130,31,7},{138,31,9},{2,32,6},{9,32,8},{20,32,2},{25,32,8},{34,32,4},{51,32,4},{64,32,5},{71,32,4},{77,32,4},{85,32,3},{98,32,3},{104,32,5},{116,32,3},{123,32,4},{129,32,4},{135,32,2},{138,32,10},{3,33,5},{9,33,8},{20,33,2},{25,33,8},{34,33,4},{50,33,4},{65,33,4},{71,33,4},{77,33,4},{85,33,3},{98,33,3},{104,33,5},{116,33,3},{123,33,4},{129,33,4},{135,33,2},{138,33,5},{144,33,4},{4,34,13},{20,34,2},{25,34,13},{50,34,4},{65,34,4},{71,34,4},{77,34,4},{85,34,3},{98,34,3},{106,34,4},{115,34,4},{123,34,4},{128,34,4},{135,34,2},{138,34,5},{145,34,4},{3,35,14},{20,35,2},{25,35,13},{50,35,3},{65,35,4},{71,35,4},{76,35,5},{85,35,3},{98,35,3},{106,35,4},{115,35,3},{123,35,4},{128,35,4},{135,35,2},{139,35,4},{145,35,4},{3,36,14},{20,36,2},{25,36,13},{50,36,2},{65,36,4},{71,36,4},{76,36,5},{85,36,3},{98,36,3},{106,36,5},{114,36,4},{123,36,4},{128,36,4},{135,36,2},{139,36,4},{145,36,4},{3,37,9},{13,37,4},{20,37,2},{25,37,13},{50,37,2},{65,37,4},{71,37,10},{85,37,3},{98,37,3},{106,37,5},{114,37,4},{123,37,4},{128,37,4},{135,37,2},{139,37,4},{145,37,4},{3,38,9},{13,38,4},{20,38,2},{25,38,13},{50,38,2},{65,38,4},{71,38,4},{77,38,5},{85,38,3},{98,38,3},{107,38,4},{114,38,2},{123,38,4},{128,38,4},{135,38,2},{138,38,5},{145,38,4},{2,39,10},{13,39,4},{18,39,4},{25,39,13},{50,39,3},{65,39,4},{71,39,4},{78,39,4},{85,39,3},{98,39,3},{107,39,4},{113,39,3},{123,39,4},{128,39,4},{135,39,2},{138,39,5},{145,39,4},{2,40,10},{13,40,4},{18,40,4},{25,40,14},{50,40,4},{65,40,4},{71,40,4},{79,40,3},{85,40,3},{98,40,3},{108,40,8},{123,40,4},{128,40,4},{135,40,2},{138,40,5},{145,40,4},{1,41,11},{13,41,4},{18,41,4},{25,41,16},{50,41,4},{65,41,4},{71,41,4},{80,41,2},{85,41,3},{98,41,3},{108,41,7},{123,41,4},{129,41,3},{135,41,2},{139,41,4},{144,41,4},{0,42,12},{13,42,4},{18,42,4},{25,42,16},{50,42,4},{64,42,4},{71,42,4},{80,42,2},{85,42,3},{98,42,3},{108,42,7},{123,42,4},{129,42,4},{135,42,2},{139,42,4},{144,42,4},{0,43,5},{8,43,9},{18,43,4},{25,43,9},{36,43,5},{51,43,4},{64,43,4},{71,43,4},{79,43,3},{85,43,3},{94,43,1},{98,43,3},{110,43,5},{123,43,4},{129,43,8},{139,43,9},{0,44,5},{8,44,9},{18,44,4},{25,44,9},{36,44,5},{51,44,4},{56,44,1},{62,44,6},{71,44,4},{78,44,4},{85,44,3},{92,44,3},{98,44,3},{110,44,4},{123,44,4},{130,44,7},{139,44,8},{0,45,6},{8,45,9},{18,45,4},{25,45,8},{36,45,5},{51,45,7},{61,45,6},{70,45,5},{77,45,6},{85,45,3},{91,45,5},{98,45,3},{110,45,4},{123,45,4},{131,45,6},{138,45,8},{1,46,7},{9,46,8},{18,46,4},{25,46,8},{34,46,7},{53,46,13},{69,46,12},{82,46,14},{97,46,5},{110,46,4},{122,46,6},{132,46,13},{1,47,7},{9,47,8},{18,47,4},{25,47,7},{34,47,7},{55,47,8},{70,47,3},{74,47,3},{82,47,12},{97,47,3},{111,47,2},{121,47,7},{135,47,8},{2,48,6},{10,48,21},{34,48,6},{55,48,7},{71,48,2},{75,48,2},{83,48,11},{97,48,2},{111,48,1},{122,48,6},{135,48,8},{2,49,6},{10,49,20},{34,49,6},{135,49,8},{1,50,7},{12,50,17},{34,50,7},{135,50,8},{1,51,7},{13,51,16},{33,51,8},{135,51,8},{2,52,7},{13,52,4},{18,52,6},{25,52,4},{33,52,7},{134,52,2},{139,52,3},{3,53,7},{13,53,4},{18,53,5},{25,53,4},{32,53,7},{135,53,1},{140,53,2},{5,54,6},{13,54,4},{18,54,4},{25,54,4},{31,54,6},{8,55,3},{12,55,5},{18,55,4},{25,55,4},{31,55,3},{10,56,7},{18,56,4},{25,56,5},{11,57,6},{18,57,4},{25,57,5},{12,58,5},{18,58,4},{25,58,5},{14,59,8},{24,59,3},{15,60,7},{23,60,4},{16,61,6},{24,61,2},{18,62,4},{18,63,4},{18,64,4},{18,65,3},{18,66,3},{18,67,3}}
local logoW,logoH=149,68
local function deployment(nick,mode)
 if mode=='return' then
  local p=db.returnPosition
  if not p then return false,'No return position' end
  local ok=commands.exec(('execute in %s run tp KORPS23 %.4f %.4f %.4f'):format(p.dim,p.x,p.y,p.z))
  if ok then db.returnPosition=nil; save() end
  return ok,ok and 'Returned' or 'Return failed'
 end
 local found
 for _,t in ipairs(db.targets) do if t.name:lower()==nick:lower() then found=t; break end end
 if not found or not found.name:match('^[%w_]+
 local W,H=db.gpu.width,db.gpu.height; local scale=H/810
 local function rect(x,y,w,h,r,g,b) gpu.fillRect(id,math.floor(x),math.floor(y),math.max(1,math.floor(w)),math.max(1,math.floor(h)),r,g,b) end
 local function txt(x,y,v,size,r,g,b) gpu.drawText(id,tostring(v),math.floor(x),math.floor(y),r or 225,g or 225,b or 230,'DejaVu Sans Mono',math.max(8,math.floor(size*scale)),'plain') end
 local function line(x,y,a,b,r,g,bl) local n=math.max(1,math.ceil(math.max(math.abs(a-x),math.abs(b-y))/3)); for i=0,n do rect(x+(a-x)*i/n,y+(b-y)*i/n,3,3,r,g,bl) end end
 local function brand(x,y,k) for _,v in ipairs(logo) do rect(x+v[1]*k,y+v[2]*k,v[3]*k,k,205,210,218) end end
 local mw,mh=physical.getSize(); hits={}
 local function hit(x,y,w,h,fn) hits[#hits+1]={x=math.floor(x/W*mw)+1,y=math.floor(y/H*mh)+1,n=math.ceil(w/W*mw)+1,hh=math.ceil(h/H*mh)+1,fn=fn} end
 local function btn(x,y,w,h,label,fn) rect(x,y,w,h,48,17,25); rect(x,y,w,3,170,45,60); txt(x+12,y+8,label,23,240,160,165); hit(x,y,w,h,fn) end
 gpu.clear(id,8,9,12); rect(0,0,W,100*scale,24,12,18); rect(0,98*scale,W,2,230,45,65); brand(24,8*scale,math.min(1.25*scale,80*scale/logoH)); txt(W*.22,18*scale,'OMNIS / SURVEILLANCE',38,240,65,80); txt(W*.22,62*scale,'OBLIVIO // STRATEGIC INTELLIGENCE / V3.5',19,160,145,155)
 local count=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then count=count+1 end end
 txt(W*.78,32*scale,'ONLINE '..count..' / '..#db.targets,26,90,220,155)
 local top=115*scale; local bottom=H-80*scale; local split=W*.61; local cx=split*.5; local cy=(top+bottom)/2; local rad=math.min(split*.42/2.02,(bottom-top)*.43); local aspect=2.02
 rect(12,top,split-24,bottom-top,14,12,18); rect(split,top,W-split-12,bottom-top,19,15,22); rect(12,top,split-24,3,125,35,48); rect(split,top,W-split-12,3,125,35,48); rect(split,top,3,bottom-top,80,30,40)
 local target=db.targets[selected]; local origin=db.origin; local dimension=db.dimension or 'minecraft:overworld'; if follow and target and target.last then origin=target.last; dimension=origin.dim end
 if tab=='RADAR' then
 for j=1,4 do for i=0,159 do local a=i*math.pi/80; local b=a+math.pi/80; line(cx+math.cos(a)*rad*aspect*j/4,cy+math.sin(a)*rad*j/4,cx+math.cos(b)*rad*aspect*j/4,cy+math.sin(b)*rad*j/4,85,36,48) end end
 for j=0,7 do local a=j*math.pi/4; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,54,29,39) end
 for j=0,9 do local a=phase-j*.035; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,math.floor(220-j*17),35,52) end
 txt(cx-8,cy-rad-30*scale,'N',22); txt(cx-8,cy+rad+8,'S',22); txt(cx-rad*aspect-30,cy,'W',22); txt(cx+rad*aspect+12,cy,'E',22)
 local function project(p) local x,z=(p.x-origin.x)/db.range,(p.z-origin.z)/db.range; local d=math.sqrt(x*x+z*z); if d>1 then x,z=x/d,z/d end; return cx+x*rad*aspect,cy+z*rad,d end
 for i,t in ipairs(db.targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online then local tr=trails[t.name] or {}; local ax,ay; for _,v in ipairs(tr) do if v.dim==dimension then local x,y=project(v); if ax then line(ax,ay,x,y,95,35,48) end; ax,ay=x,y end end; local x,y,d=project(p); if p.dim~=dimension then y=top+65*scale+(i%8)*28*scale; x=35 end; rect(x-5,y-5,10,10,245,65,d>1 and 20 or 85); if i==selected then rect(x-12,y-12,24,2,255,180,185); rect(x-12,y+12,24,2,255,180,185) end; txt(math.min(x+14,split-220),y-20,displayName(t)..(p.dim~=dimension and ' ['..p.dim..']' or ''),20,245,150,155) end end
 txt(28,top+12,'LIVE RADAR / '..dimension,22,180,100,115); txt(28,bottom-35*scale,'RANGE '..db.range..' BLOCKS',20)
 else txt(28,top+15,'SIGNAL ARCHIVES',32,240,65,80); for i=1,math.min(#events,12) do local e=events[#events-i+1]; txt(32,top+(40+i*38)*scale,e.name..' / '..e.status,24) end end
 local sx=split+24; txt(sx,top+12,'REGISTERED TARGETS',27,240,65,80); local rows=math.max(1,math.floor((bottom-top-260*scale)/(42*scale))); page=math.min(page,math.max(1,math.ceil(#db.targets/rows)))
 for j=1,rows do local i=(page-1)*rows+j; local t=db.targets[i]; if t then local y=top+(50+(j-1)*42)*scale; rect(sx,y,W-sx-30,38*scale,i==selected and 65 or 30,20,30); txt(sx+10,y+5,displayName(t),25); local online=runtime[t.name] and runtime[t.name].online; txt(W-230*scale,y+5,online and 'TRACKING' or 'OFFLINE',20,online and 80 or 180,online and 220 or 110,120); hit(sx,y,W-sx-30,38*scale,function() selected=i end) end end
 local y=bottom-205*scale; txt(sx,y,'TARGET INTELLIGENCE',26,240,65,80); if target then local p=target.last; txt(sx,y+38*scale,displayName(target)..(target.alias and target.alias~='' and ' / '..target.name or ''),30); if p then txt(sx,y+78*scale,('X %.1f  Y %.1f  Z %.1f'):format(p.x,p.y,p.z),24); txt(sx,y+115*scale,p.dim,23); txt(sx,y+150*scale,('VELOCITY %.1f b/s'):format(runtime[target.name] and runtime[target.name].online and runtime[target.name].speed or 0),23); txt(sx,y+180*scale,('DISTANCE %.0f b'):format(math.sqrt((p.x-db.origin.x)^2+(p.z-db.origin.z)^2)),18) end end
 local bw=W/7; local labels={'RADAR','ARCHIVES','ZOOM +','ZOOM -',follow and 'FOLLOW ON' or 'FOLLOW OFF','PREV','NEXT'}; local actions={function() tab='RADAR' end,function() tab='ARCHIVES' end,function() db.range=math.max(256000,db.range/2); save() end,function() db.range=math.min(33554432,db.range*2); save() end,function() follow=not follow end,function() page=math.max(1,page-1) end,function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end}; for i=1,7 do btn((i-1)*bw+5,H-65*scale,bw-10,55*scale,labels[i],actions[i]) end
 gpu.updateDisplay(id)
end

local function render() sleep(3); local retry=0; while true do if not gpu and db.gpu and os.clock()>=retry then retry=os.clock()+5; bind() end; phase=(phase+0.12)%(2*math.pi); if gpu then mon=virtual; local ok,e=pcall(function() native() end); if not ok then gpuError=tostring(e); gpu=nil; hits={}; -- GPU error retained for diagnostics
 end else physical.setBackgroundColor(colors.black); physical.clear(); physical.setCursorPos(1,1); physical.setTextColor(colors.red); physical.write('DIRECTGPU OFFLINE - see gpu-status'); hits={} end; sleep(0.25) end end
local function touch() while true do local _,side,x,y=os.pullEvent('monitor_touch'); if side==peripheral.getName(physical) then for _,b in ipairs(hits) do if y>=b.y and y<b.y+(b.hh or 1) and x>=b.x and x<b.x+b.n then b.fn(); break end end end end end
local function admin()
 local menus={
 MAIN={{'Target management','TARGETS'},{'Radar configuration','RADAR'},{'Signal archives','archives'},{'Tactical deployment','DEPLOY'},{'GPU and diagnostics','GPU'},{'Command console','CONSOLE'}},
 DEPLOY={{'Teleport to player','TP'},{'Deploy 5 blocks behind','TP5'},{'Deploy 10 blocks behind','TP10'},{'Return to previous position','TPRETURN'}},
 TARGETS={{'Register nickname','ADD'},{'Remove nickname','REMOVE'},{'Live intelligence','list'},{'Select tracked player','SELECT'},{'Edit SMP alias','ALIAS'}},
 RADAR={{'Set radar range','RANGE'},{'Range: 256,000 blocks','range 256000'},{'Range: 1,000,000 blocks','range 1000000'},{'Toggle follow mode','follow'},{'Set radar origin','ORIGIN'},{'Set dimension','DIM'}},
 GPU={{'Connection status','gpu-status'},{'Enumerate displays','gpu-list'},{'Reconnect GPU','gpu-retry'},{'Enable GPU','gpu-bind left 0 2624 810'}}
 }
 local section,choice='MAIN',1
 local function paint(x,y,v,fg,bg)
  local w,h=term.getSize(); if y>h or x>w then return end
  term.setCursorPos(x,y); term.setTextColor(fg or colors.white); term.setBackgroundColor(bg or colors.black); term.write(tostring(v):sub(1,w-x+1))
 end
 local function dashboard()
  local w,h=term.getSize(); term.setBackgroundColor(colors.black); term.clear()
  paint(1,1,string.rep(' ',w),colors.white,colors.red); paint(2,1,'OBLIVIO / OMNIS 3.5',colors.white,colors.red)
  paint(2,2,'STRATEGIC INTELLIGENCE / '..section,colors.lightGray)
  local online=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then online=online+1 end end
  paint(2,4,'GPU '..(gpu and 'ONLINE' or 'OFFLINE'),gpu and colors.lime or colors.red)
  paint(24,4,'LIVE '..online..'/'..#db.targets,colors.white)
  paint(2,5,'RANGE '..db.range..' BLOCKS',colors.lightGray); paint(2,6,string.rep('-',w-2),colors.gray)
  for i,v in ipairs(menus[section]) do
   local active=i==choice; local bg=active and colors.red or colors.black
   paint(2,6+i,string.rep(' ',w-2),colors.white,bg)
   paint(3,6+i,(active and '> ' or '  ')..string.format('%02d  %s',i,v[1]),active and colors.white or colors.lightGray,bg)
  end
  paint(2,h-2,string.rep('-',w-2),colors.gray)
  paint(2,h-1,'W/S MOVE   ENTER SELECT   Q BACK',colors.lightGray)
  term.setBackgroundColor(colors.black); term.setCursorBlink(false)
 end
 local function prompt(label)
  local w,h=term.getSize()
  print('')
  term.setTextColor(colors.lightGray); print(label)
  term.setBackgroundColor(colors.gray); term.setTextColor(colors.white)
  local _,y=term.getCursorPos(); term.clearLine(); term.setCursorPos(2,y)
  local value=read()
  term.setBackgroundColor(colors.black); term.setTextColor(colors.white); print('')
  return value
 end
 local function choose()
  while true do
   dashboard(); local _,k=os.pullEvent('key')
   if k==keys.w or k==keys.up then choice=(choice-2)%#menus[section]+1
   elseif k==keys.s or k==keys.down then choice=choice%#menus[section]+1
   elseif k==keys.q or k==keys.backspace then section='MAIN'; choice=1
   elseif k==keys.enter or k==keys.numPadEnter then
    local action=menus[section][choice][2]
    if menus[action] then section=action; choice=1 else return action end
   end
  end
 end
 while true do
  local line=choose(); term.setBackgroundColor(colors.black); term.clear(); term.setCursorPos(1,1); term.setTextColor(colors.red); local tw,th=term.getSize()
  paint(1,1,string.rep(' ',tw),colors.white,colors.red)
  paint(2,1,'OBLIVIO / OPERATIONS',colors.white,colors.red)
  paint(2,3,section..' / '..menus[section][choice][1],colors.lightGray)
  paint(2,4,string.rep('-',tw-2),colors.gray)
  term.setCursorPos(2,6); term.setBackgroundColor(colors.black); term.setTextColor(colors.white)
  if line=='TP' or line=='TP5' or line=='TP10' or line=='TPRETURN' then
   local mode=line=='TPRETURN' and 'return' or line=='TP5' and '5' or line=='TP10' and '10' or 'direct'
   local nick=''
   if mode~='return' then
    for i,t in ipairs(db.targets) do print(i..' '..displayName(t)..' / '..t.name) end
    local i=tonumber(prompt('Target number: ')); if i and db.targets[i] then nick=db.targets[i].name end
   end
   if (mode=='return' or nick~='') and prompt('Type YES to confirm: ')=='YES' then local ok,msg=deployment(nick,mode); print(msg) else print('Cancelled') end
   line='noop'
  elseif line=='ADD' then local nick=prompt('Minecraft username: '); local alias=prompt('SMP alias (optional): '); line='add '..nick..(alias~='' and ' '..alias or '')
  elseif line=='ALIAS' then line='alias '..prompt('Minecraft username: ')..' '..prompt('New SMP alias (empty clears): ')
  elseif line=='REMOVE' then line='remove '..prompt('Nickname: ')
  elseif line=='RANGE' then line='range '..prompt('Range (min 256000): ')
  elseif line=='ORIGIN' then line='origin '..prompt('X Z: ')
  elseif line=='DIM' then line='dim '..prompt('Dimension: ')
  elseif line=='SELECT' then for i,t in ipairs(db.targets) do print(i..' '..displayName(t)..' / '..t.name) end; local i=tonumber(prompt('Target number: ')); if i and db.targets[i] then selected=i; print('Target selected') end; line='noop'
  elseif line=='CONSOLE' then print('gpu-list | gpu-retry | gpu-status'); print('gpu-create SIDE X Y Z FACE'); print('gpu-bind SIDE ID WIDTH HEIGHT'); print('gpu-off | add NAME | remove NAME'); print('origin X Z | dim ID | range N'); line=prompt('COMMAND > ') end;
 local cmd,arg=line:match('^(%S+)%s*(.-)%s*$'); arg=arg or ''
 if cmd=='add' or cmd=='alias' then
  local nick,alias=arg:match('^([%w_]+)%s*(.*)$')
  if not nick or #nick>16 or #alias>32 then print('Invalid username or alias')
  else
   local found
   for _,t in ipairs(db.targets) do if t.name:lower()==nick:lower() then found=t; break end end
   if cmd=='alias' then
    if found then found.alias=alias; save(); print('Alias updated') else print('Target not found') end
   elseif found then print('Already registered')
   else db.targets[#db.targets+1]={name=nick,alias=alias}; save(); print('Registered') end
  end
 elseif cmd=='remove' then for i=#db.targets,1,-1 do if db.targets[i].name:lower()==arg:lower() then table.remove(db.targets,i) end end; selected=math.max(1,math.min(selected,#db.targets)); page=1; save()
 elseif cmd=='gpu-list' then for _,n in ipairs(peripheral.getNames()) do if peripheral.hasType(n,'directgpu') then local g=peripheral.wrap(n); print(n); for _,i in ipairs(g.listDisplays()) do print(i..' '..textutils.serialize(g.getDisplayInfo(i))) end end end
 elseif cmd=='gpu-create' then local side,x,y,z,face=arg:match('^(%S+)%s+(%-?%d+)%s+(%-?%d+)%s+(%-?%d+)%s+(%a+)$'); if side then local g=peripheral.wrap(side); if g and peripheral.hasType(side,'directgpu') then local ok,i=pcall(g.createDisplayWithResolution,tonumber(x),tonumber(y),tonumber(z),face,8,5,2); if not ok or type(i)~='number' then ok,i=pcall(g.createDisplayAt,tonumber(x),tonumber(y),tonumber(z),face,8,5) end; print(ok and textutils.serialize(i) or tostring(i)); if ok and type(i)=='number' then print(textutils.serialize(g.getDisplayInfo(i))) end end end
 elseif cmd=='gpu-bind' then local side,i,w,h=arg:match('^(%S+)%s+(%d+)%s+(%d+)%s+(%d+)$'); if side and tonumber(w)>0 and tonumber(h)>0 then db.gpuDisabled=false; db.gpu={side=side,id=tonumber(i),width=tonumber(w),height=tonumber(h)}; bind(); save(); print(gpuError or 'GPU bound') end
 elseif cmd=='gpu-off' then db.gpuDisabled=true; db.gpu=nil; bind(); save()
 elseif cmd=='gpu-status' then print(gpuError or 'GPU active'); if db.gpu then print(textutils.serialize(db.gpu)) end
 elseif cmd=='gpu-retry' then bind(); print(gpuError or 'GPU active')
 elseif cmd=='archives' then for i=math.max(1,#events-12),#events do local e=events[i]; print(e.name..' '..e.status) end
 elseif cmd=='follow' then follow=not follow; print('Follow: '..tostring(follow))
 elseif cmd=='menu' then print('01 Register | 02 Remove | 03 Targets | 04 Range | 05 GPU | 06 Archives | 07 Follow | 08 Diagnostics')
 elseif cmd=='list' then for _,t in ipairs(db.targets) do local rr=runtime[t.name]; term.setTextColor(rr and rr.online and colors.lime or colors.gray); print((rr and rr.online and '[LIVE] ' or '[OFF]  ')..displayName(t)); term.setTextColor(colors.white); if t.alias and t.alias~='' then print('  MC: '..t.name) end; if t.last then print(('  X %.0f Y %.0f Z %.0f'):format(t.last.x,t.last.y,t.last.z)) end end
 elseif cmd=='origin' then local x,z=arg:match('^(%-?%d+)%s+(%-?%d+)$'); if x then db.origin.x=tonumber(x); db.origin.z=tonumber(z); save() end
 elseif cmd=='dim' and arg:match('^[%w_:%-./]+$') then db.dimension=arg; save()
 elseif cmd=='range' and tonumber(arg) and tonumber(arg)>=256000 and tonumber(arg)<=33554432 then db.range=tonumber(arg); save(); print('Range: '..db.range)
 elseif cmd=='noop' then
 elseif cmd=='range' then print('Allowed: 256000 - 33554432')
 else print('Unknown command / use option 9') end
 term.setTextColor(colors.lightGray); print(''); write('Q / ENTER - RETURN'); repeat local _,k=os.pullEvent('key') until k==keys.q or k==keys.enter; term.setTextColor(colors.white)
 end
end
local function autosave() while true do sleep(10); save() end end
parallel.waitForAny(poll,render,touch,admin,autosave)
) then return false,'Invalid target' end
 local pos=query('KORPS23','Pos'); local dim=query('KORPS23','Dimension')
 local x,y,z
 if pos then x,y,z=pos:match('%[([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?%]') end
 dim=dim and dim:match('([%w_.-]+:[%w_./-]+)')
 if not tonumber(x) or not tonumber(y) or not tonumber(z) or not dim then return false,'Cannot save operator position' end
 local command='tp KORPS23 '..found.name
 if mode=='5' or mode=='10' then
  command='execute at '..found.name..' positioned ^ ^ ^-'..mode..' if block ~ ~ ~ minecraft:air if block ~ ~1 ~ minecraft:air unless block ~ ~-1 ~ minecraft:air run tp KORPS23 ~ ~ ~'
 end
 local ok=commands.exec(command)
 if ok then db.returnPosition={x=tonumber(x),y=tonumber(y),z=tonumber(z),dim=dim}; events[#events+1]={name=found.name,status='DEPLOYMENT'}; save() end
 return ok,ok and 'Deployment complete' or 'Deployment failed / unsafe destination'
end
local function native()
 local W,H=db.gpu.width,db.gpu.height; local scale=H/810
 local function rect(x,y,w,h,r,g,b) gpu.fillRect(id,math.floor(x),math.floor(y),math.max(1,math.floor(w)),math.max(1,math.floor(h)),r,g,b) end
 local function txt(x,y,v,size,r,g,b) gpu.drawText(id,tostring(v),math.floor(x),math.floor(y),r or 225,g or 225,b or 230,'DejaVu Sans Mono',math.max(8,math.floor(size*scale)),'plain') end
 local function line(x,y,a,b,r,g,bl) local n=math.max(1,math.ceil(math.max(math.abs(a-x),math.abs(b-y))/3)); for i=0,n do rect(x+(a-x)*i/n,y+(b-y)*i/n,3,3,r,g,bl) end end
 local function brand(x,y,k) for _,v in ipairs(logo) do rect(x+v[1]*k,y+v[2]*k,v[3]*k,k,205,210,218) end end
 local mw,mh=physical.getSize(); hits={}
 local function hit(x,y,w,h,fn) hits[#hits+1]={x=math.floor(x/W*mw)+1,y=math.floor(y/H*mh)+1,n=math.ceil(w/W*mw)+1,hh=math.ceil(h/H*mh)+1,fn=fn} end
 local function btn(x,y,w,h,label,fn) rect(x,y,w,h,48,17,25); rect(x,y,w,3,170,45,60); txt(x+12,y+8,label,23,240,160,165); hit(x,y,w,h,fn) end
 gpu.clear(id,8,9,12); rect(0,0,W,100*scale,24,12,18); rect(0,98*scale,W,2,230,45,65); brand(24,8*scale,math.min(1.25*scale,80*scale/logoH)); txt(W*.22,18*scale,'OMNIS / SURVEILLANCE',38,240,65,80); txt(W*.22,62*scale,'OBLIVIO // STRATEGIC INTELLIGENCE / V3.5',19,160,145,155)
 local count=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then count=count+1 end end
 txt(W*.78,32*scale,'ONLINE '..count..' / '..#db.targets,26,90,220,155)
 local top=115*scale; local bottom=H-80*scale; local split=W*.61; local cx=split*.5; local cy=(top+bottom)/2; local rad=math.min(split*.42/2.02,(bottom-top)*.43); local aspect=2.02
 rect(12,top,split-24,bottom-top,14,12,18); rect(split,top,W-split-12,bottom-top,19,15,22); rect(12,top,split-24,3,125,35,48); rect(split,top,W-split-12,3,125,35,48); rect(split,top,3,bottom-top,80,30,40)
 local target=db.targets[selected]; local origin=db.origin; local dimension=db.dimension or 'minecraft:overworld'; if follow and target and target.last then origin=target.last; dimension=origin.dim end
 if tab=='RADAR' then
 for j=1,4 do for i=0,159 do local a=i*math.pi/80; local b=a+math.pi/80; line(cx+math.cos(a)*rad*aspect*j/4,cy+math.sin(a)*rad*j/4,cx+math.cos(b)*rad*aspect*j/4,cy+math.sin(b)*rad*j/4,85,36,48) end end
 for j=0,7 do local a=j*math.pi/4; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,54,29,39) end
 for j=0,9 do local a=phase-j*.035; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,math.floor(220-j*17),35,52) end
 txt(cx-8,cy-rad-30*scale,'N',22); txt(cx-8,cy+rad+8,'S',22); txt(cx-rad*aspect-30,cy,'W',22); txt(cx+rad*aspect+12,cy,'E',22)
 local function project(p) local x,z=(p.x-origin.x)/db.range,(p.z-origin.z)/db.range; local d=math.sqrt(x*x+z*z); if d>1 then x,z=x/d,z/d end; return cx+x*rad*aspect,cy+z*rad,d end
 for i,t in ipairs(db.targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online and p.dim==dimension then local tr=trails[t.name] or {}; local ax,ay; for _,v in ipairs(tr) do if v.dim==dimension then local x,y=project(v); if ax then line(ax,ay,x,y,95,35,48) end; ax,ay=x,y end end; local x,y,d=project(p); rect(x-5,y-5,10,10,245,65,d>1 and 20 or 85); if i==selected then rect(x-12,y-12,24,2,255,180,185); rect(x-12,y+12,24,2,255,180,185) end; txt(math.min(x+14,split-220),y-20,displayName(t),20,245,150,155) end end
 txt(28,top+12,'LIVE RADAR / '..dimension,22,180,100,115); txt(28,bottom-35*scale,'RANGE '..db.range..' BLOCKS',20)
 else txt(28,top+15,'SIGNAL ARCHIVES',32,240,65,80); for i=1,math.min(#events,12) do local e=events[#events-i+1]; txt(32,top+(40+i*38)*scale,e.name..' / '..e.status,24) end end
 local sx=split+24; txt(sx,top+12,'REGISTERED TARGETS',27,240,65,80); local rows=math.max(1,math.floor((bottom-top-260*scale)/(42*scale))); page=math.min(page,math.max(1,math.ceil(#db.targets/rows)))
 for j=1,rows do local i=(page-1)*rows+j; local t=db.targets[i]; if t then local y=top+(50+(j-1)*42)*scale; rect(sx,y,W-sx-30,38*scale,i==selected and 65 or 30,20,30); txt(sx+10,y+5,displayName(t),25); local online=runtime[t.name] and runtime[t.name].online; txt(W-230*scale,y+5,online and 'TRACKING' or 'OFFLINE',20,online and 80 or 180,online and 220 or 110,120); hit(sx,y,W-sx-30,38*scale,function() selected=i end) end end
 local y=bottom-205*scale; txt(sx,y,'TARGET INTELLIGENCE',26,240,65,80); if target then local p=target.last; txt(sx,y+38*scale,displayName(target)..(target.alias and target.alias~='' and ' / '..target.name or ''),30); if p then txt(sx,y+78*scale,('X %.1f  Y %.1f  Z %.1f'):format(p.x,p.y,p.z),24); txt(sx,y+115*scale,p.dim,23); txt(sx,y+150*scale,('VELOCITY %.1f b/s'):format(runtime[target.name] and runtime[target.name].online and runtime[target.name].speed or 0),23); txt(sx,y+180*scale,('DISTANCE %.0f b'):format(math.sqrt((p.x-db.origin.x)^2+(p.z-db.origin.z)^2)),18) end end
 local bw=W/7; local labels={'RADAR','ARCHIVES','ZOOM +','ZOOM -',follow and 'FOLLOW ON' or 'FOLLOW OFF','PREV','NEXT'}; local actions={function() tab='RADAR' end,function() tab='ARCHIVES' end,function() db.range=math.max(256000,db.range/2); save() end,function() db.range=math.min(33554432,db.range*2); save() end,function() follow=not follow end,function() page=math.max(1,page-1) end,function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end}; for i=1,7 do btn((i-1)*bw+5,H-65*scale,bw-10,55*scale,labels[i],actions[i]) end
 gpu.updateDisplay(id)
end

local function render() sleep(3); local retry=0; while true do if not gpu and db.gpu and os.clock()>=retry then retry=os.clock()+5; bind() end; phase=(phase+0.12)%(2*math.pi); if gpu then mon=virtual; local ok,e=pcall(function() native() end); if not ok then gpuError=tostring(e); gpu=nil; hits={}; -- GPU error retained for diagnostics
 end else physical.setBackgroundColor(colors.black); physical.clear(); physical.setCursorPos(1,1); physical.setTextColor(colors.red); physical.write('DIRECTGPU OFFLINE - see gpu-status'); hits={} end; sleep(0.25) end end
local function touch() while true do local _,side,x,y=os.pullEvent('monitor_touch'); if side==peripheral.getName(physical) then for _,b in ipairs(hits) do if y>=b.y and y<b.y+(b.hh or 1) and x>=b.x and x<b.x+b.n then b.fn(); break end end end end end
local function admin()
 local menus={
 MAIN={{'Target management','TARGETS'},{'Radar configuration','RADAR'},{'Signal archives','archives'},{'GPU and diagnostics','GPU'},{'Command console','CONSOLE'}},
 TARGETS={{'Register nickname','ADD'},{'Remove nickname','REMOVE'},{'Live intelligence','list'},{'Select tracked player','SELECT'},{'Edit SMP alias','ALIAS'}},
 RADAR={{'Set radar range','RANGE'},{'Range: 256,000 blocks','range 256000'},{'Range: 1,000,000 blocks','range 1000000'},{'Toggle follow mode','follow'},{'Set radar origin','ORIGIN'},{'Set dimension','DIM'}},
 GPU={{'Connection status','gpu-status'},{'Enumerate displays','gpu-list'},{'Reconnect GPU','gpu-retry'},{'Enable GPU','gpu-bind left 0 2624 810'}}
 }
 local section,choice='MAIN',1
 local function paint(x,y,v,fg,bg)
  local w,h=term.getSize(); if y>h or x>w then return end
  term.setCursorPos(x,y); term.setTextColor(fg or colors.white); term.setBackgroundColor(bg or colors.black); term.write(tostring(v):sub(1,w-x+1))
 end
 local function dashboard()
  local w,h=term.getSize(); term.setBackgroundColor(colors.black); term.clear()
  paint(1,1,string.rep(' ',w),colors.white,colors.red); paint(2,1,'OBLIVIO / OMNIS 3.5',colors.white,colors.red)
  paint(2,2,'STRATEGIC INTELLIGENCE / '..section,colors.lightGray)
  local online=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then online=online+1 end end
  paint(2,4,'GPU '..(gpu and 'ONLINE' or 'OFFLINE'),gpu and colors.lime or colors.red)
  paint(24,4,'LIVE '..online..'/'..#db.targets,colors.white)
  paint(2,5,'RANGE '..db.range..' BLOCKS',colors.lightGray); paint(2,6,string.rep('-',w-2),colors.gray)
  for i,v in ipairs(menus[section]) do
   local active=i==choice; local bg=active and colors.red or colors.black
   paint(2,6+i,string.rep(' ',w-2),colors.white,bg)
   paint(3,6+i,(active and '> ' or '  ')..string.format('%02d  %s',i,v[1]),active and colors.white or colors.lightGray,bg)
  end
  paint(2,h-2,string.rep('-',w-2),colors.gray)
  paint(2,h-1,'W/S MOVE   ENTER SELECT   Q BACK',colors.lightGray)
  term.setBackgroundColor(colors.black); term.setCursorBlink(false)
 end
 local function prompt(label)
  local w,h=term.getSize()
  print('')
  term.setTextColor(colors.lightGray); print(label)
  term.setBackgroundColor(colors.gray); term.setTextColor(colors.white)
  local _,y=term.getCursorPos(); term.clearLine(); term.setCursorPos(2,y)
  local value=read()
  term.setBackgroundColor(colors.black); term.setTextColor(colors.white); print('')
  return value
 end
 local function choose()
  while true do
   dashboard(); local _,k=os.pullEvent('key')
   if k==keys.w or k==keys.up then choice=(choice-2)%#menus[section]+1
   elseif k==keys.s or k==keys.down then choice=choice%#menus[section]+1
   elseif k==keys.q or k==keys.backspace then section='MAIN'; choice=1
   elseif k==keys.enter or k==keys.numPadEnter then
    local action=menus[section][choice][2]
    if menus[action] then section=action; choice=1 else return action end
   end
  end
 end
 while true do
  local line=choose(); term.setBackgroundColor(colors.black); term.clear(); term.setCursorPos(1,1); term.setTextColor(colors.red); local tw,th=term.getSize()
  paint(1,1,string.rep(' ',tw),colors.white,colors.red)
  paint(2,1,'OBLIVIO / OPERATIONS',colors.white,colors.red)
  paint(2,3,section..' / '..menus[section][choice][1],colors.lightGray)
  paint(2,4,string.rep('-',tw-2),colors.gray)
  term.setCursorPos(2,6); term.setBackgroundColor(colors.black); term.setTextColor(colors.white)
  if line=='ADD' then local nick=prompt('Minecraft username: '); local alias=prompt('SMP alias (optional): '); line='add '..nick..(alias~='' and ' '..alias or '')
  elseif line=='ALIAS' then line='alias '..prompt('Minecraft username: ')..' '..prompt('New SMP alias (empty clears): ')
  elseif line=='REMOVE' then line='remove '..prompt('Nickname: ')
  elseif line=='RANGE' then line='range '..prompt('Range (min 256000): ')
  elseif line=='ORIGIN' then line='origin '..prompt('X Z: ')
  elseif line=='DIM' then line='dim '..prompt('Dimension: ')
  elseif line=='SELECT' then for i,t in ipairs(db.targets) do print(i..' '..displayName(t)..' / '..t.name) end; local i=tonumber(prompt('Target number: ')); if i and db.targets[i] then selected=i; print('Target selected') end; line='noop'
  elseif line=='CONSOLE' then print('gpu-list | gpu-retry | gpu-status'); print('gpu-create SIDE X Y Z FACE'); print('gpu-bind SIDE ID WIDTH HEIGHT'); print('gpu-off | add NAME | remove NAME'); print('origin X Z | dim ID | range N'); line=prompt('COMMAND > ') end;
 local cmd,arg=line:match('^(%S+)%s*(.-)%s*$'); arg=arg or ''
 if cmd=='add' or cmd=='alias' then
  local nick,alias=arg:match('^([%w_]+)%s*(.*)$')
  if not nick or #nick>16 or #alias>32 then print('Invalid username or alias')
  else
   local found
   for _,t in ipairs(db.targets) do if t.name:lower()==nick:lower() then found=t; break end end
   if cmd=='alias' then
    if found then found.alias=alias; save(); print('Alias updated') else print('Target not found') end
   elseif found then print('Already registered')
   else db.targets[#db.targets+1]={name=nick,alias=alias}; save(); print('Registered') end
  end
 elseif cmd=='remove' then for i=#db.targets,1,-1 do if db.targets[i].name:lower()==arg:lower() then table.remove(db.targets,i) end end; selected=math.max(1,math.min(selected,#db.targets)); page=1; save()
 elseif cmd=='gpu-list' then for _,n in ipairs(peripheral.getNames()) do if peripheral.hasType(n,'directgpu') then local g=peripheral.wrap(n); print(n); for _,i in ipairs(g.listDisplays()) do print(i..' '..textutils.serialize(g.getDisplayInfo(i))) end end end
 elseif cmd=='gpu-create' then local side,x,y,z,face=arg:match('^(%S+)%s+(%-?%d+)%s+(%-?%d+)%s+(%-?%d+)%s+(%a+)$'); if side then local g=peripheral.wrap(side); if g and peripheral.hasType(side,'directgpu') then local ok,i=pcall(g.createDisplayWithResolution,tonumber(x),tonumber(y),tonumber(z),face,8,5,2); if not ok or type(i)~='number' then ok,i=pcall(g.createDisplayAt,tonumber(x),tonumber(y),tonumber(z),face,8,5) end; print(ok and textutils.serialize(i) or tostring(i)); if ok and type(i)=='number' then print(textutils.serialize(g.getDisplayInfo(i))) end end end
 elseif cmd=='gpu-bind' then local side,i,w,h=arg:match('^(%S+)%s+(%d+)%s+(%d+)%s+(%d+)$'); if side and tonumber(w)>0 and tonumber(h)>0 then db.gpuDisabled=false; db.gpu={side=side,id=tonumber(i),width=tonumber(w),height=tonumber(h)}; bind(); save(); print(gpuError or 'GPU bound') end
 elseif cmd=='gpu-off' then db.gpuDisabled=true; db.gpu=nil; bind(); save()
 elseif cmd=='gpu-status' then print(gpuError or 'GPU active'); if db.gpu then print(textutils.serialize(db.gpu)) end
 elseif cmd=='gpu-retry' then bind(); print(gpuError or 'GPU active')
 elseif cmd=='archives' then for i=math.max(1,#events-12),#events do local e=events[i]; print(e.name..' '..e.status) end
 elseif cmd=='follow' then follow=not follow; print('Follow: '..tostring(follow))
 elseif cmd=='menu' then print('01 Register | 02 Remove | 03 Targets | 04 Range | 05 GPU | 06 Archives | 07 Follow | 08 Diagnostics')
 elseif cmd=='list' then for _,t in ipairs(db.targets) do local rr=runtime[t.name]; term.setTextColor(rr and rr.online and colors.lime or colors.gray); print((rr and rr.online and '[LIVE] ' or '[OFF]  ')..displayName(t)); term.setTextColor(colors.white); if t.alias and t.alias~='' then print('  MC: '..t.name) end; if t.last then print(('  X %.0f Y %.0f Z %.0f'):format(t.last.x,t.last.y,t.last.z)) end end
 elseif cmd=='origin' then local x,z=arg:match('^(%-?%d+)%s+(%-?%d+)$'); if x then db.origin.x=tonumber(x); db.origin.z=tonumber(z); save() end
 elseif cmd=='dim' and arg:match('^[%w_:%-./]+$') then db.dimension=arg; save()
 elseif cmd=='range' and tonumber(arg) and tonumber(arg)>=256000 and tonumber(arg)<=33554432 then db.range=tonumber(arg); save(); print('Range: '..db.range)
 elseif cmd=='noop' then
 elseif cmd=='range' then print('Allowed: 256000 - 33554432')
 else print('Unknown command / use option 9') end
 term.setTextColor(colors.lightGray); print(''); write('Q / ENTER - RETURN'); repeat local _,k=os.pullEvent('key') until k==keys.q or k==keys.enter; term.setTextColor(colors.white)
 end
end
local function autosave() while true do sleep(10); save() end end
parallel.waitForAny(poll,render,touch,admin,autosave)
