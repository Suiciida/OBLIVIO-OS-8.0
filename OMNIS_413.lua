-- OBLIVIO OMNIS 4.1.3 - CC:Tweaked Command Computer / VESPER integration
local path='omnis.db'
local db={targets={},range=256000,origin=nil}
if fs.exists(path) then local f=fs.open(path,'r'); local d=textutils.unserialize(f.readAll()); f.close(); if type(d)=='table' and type(d.targets)=='table' then db=d end end
local function save() local f=fs.open(path..'.tmp','w'); f.write(textutils.serialize(db)); f.close(); if fs.exists(path) then fs.delete(path) end; fs.move(path..'.tmp',path) end
local physical=peripheral.find('monitor'); if not physical then error('OMNIS: connect a monitor') end
physical.setTextScale(0.5)
local mon=physical
if not commands then error('OMNIS requires Command Computer') end
local bx,by,bz=commands.getBlockPosition(); db.origin=db.origin or {x=bx,y=by,z=bz}; db.range=math.max(32,tonumber(db.range) or 256000)

-- Native DirectGPU renderer, explicitly bound to this monitor only.
local gpu,id,info
local gpuError='Not bound'
if not db.gpu and db.gpuDisabled~=true then db.gpu={side='left',id=0,width=2624,height=810} end
local buffer,px,py,fg,bg={},1,1,colors.white,colors.black
local palette={[colors.black]={8,9,12},[colors.white]={232,235,239},[colors.purple]={235,48,62},[colors.gray]={75,48,55},[colors.lightGray]={157,163,174},[colors.orange]={245,155,62},[colors.lime]={83,224,144}}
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
local roster, radarRevision, radarBridge = {}, 0, false
local previousSnapshot
local controlStatus
local function radarSnapshot()
 local ok,lines=commands.exec('data get storage oblivio:omnis_radar snapshot')
 local stamp,payload
 if ok and lines and lines[1] then
  stamp,payload=lines[1]:match('(%d+)|OMNIS1|([%w_.,;:/%-]*)')
 end
 if not stamp or os.epoch('utc')-tonumber(stamp)>20000 then radarBridge=false; roster={}; previousSnapshot=nil; return false end
 if radarBridge and payload==previousSnapshot then return true end
 radarBridge=true; previousSnapshot=payload
 local nextRoster,seen={},{}
 for row in payload:gmatch('[^;]+') do
  local name,uuid,dim,x,y,z,member,state=row:match('^([^,]+),([^,]+),([^,]+),([^,]+),([^,]+),([^,]+),([01]),([A-Z]+)
 while true do
  if radarSnapshot() then
   for _,t in ipairs(db.targets) do
    if roster[t.name] then
     local pos=roster[t.name].last
     if not t.last or t.last.x~=pos.x or t.last.y~=pos.y or t.last.z~=pos.z or t.last.dim~=pos.dim then
      local tr=trails[t.name] or {}; trails[t.name]=tr
      tr[#tr+1]=pos; if #tr>40 then table.remove(tr,1) end
     end
     t.last=pos
    end
   end
  else
  radarRevision=radarRevision+1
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
  end
  sleep(1)
 end
end
local function draw()
 local w,h=mon.getSize(); local split=math.floor(w*0.65); local cx=math.floor(split/2); local cy=math.floor((h+3)/2); local ry=math.max(2,math.floor((h-8)/2)); local rx=math.min(cx-3,ry*2); local range=db.range
 mon.setBackgroundColor(colors.black); mon.clear(); hits={}
 local function put(x,y,s,c,bg) x,y=math.floor(x),math.floor(y); if x<1 or y<1 or x>w or y>h then return end; mon.setCursorPos(x,y); mon.setTextColor(c or colors.white); mon.setBackgroundColor(bg or colors.black); mon.write(tostring(s):sub(1,w-x+1)) end
 local function button(x,y,s,fn) put(x,y,s,colors.white,colors.purple); hits[#hits+1]={x=x,y=y,n=#s,fn=fn} end
 put(2,1,'OBLIVIO // OMNIS',colors.purple); put(2,2,'STRATEGIC INTELLIGENCE / LIVE',colors.lightGray)
 for j=1,4 do for i=0,95 do local a=i*math.pi/48; put(cx+math.cos(a)*rx*j/4,cy+math.sin(a)*ry*j/4,'.',colors.gray) end end
 for i=-rx,rx do put(cx+i,cy,'-',colors.gray) end; for i=-ry,ry do put(cx,cy+i,'|',colors.gray) end
 for j=1,ry*2 do local a=phase; put(cx+math.cos(a)*rx*j/(ry*2),cy+math.sin(a)*ry*j/(ry*2),'.',colors.purple) end
 put(cx,cy,'+',colors.white); put(cx,cy-ry-1,'N',colors.lightGray); put(cx,cy+ry+1,'S',colors.lightGray)
 for i,t in ipairs(db.targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online and p.dim==(db.dimension or 'minecraft:overworld') then local dx,dz=(p.x-db.origin.x)/range,(p.z-db.origin.z)/range; local d=math.sqrt(dx*dx+dz*dz); if d>1 then dx,dz=dx/d,dz/d end; put(cx+dx*rx,cy+dz*ry,i==selected and 'X' or '*',d>1 and colors.orange or colors.purple) end end
 local sx=split+2; put(sx,3,'REGISTERED TARGETS',colors.purple); local rows=math.max(1,h-16); local first=(page-1)*rows+1
 for j=0,rows-1 do local i=first+j; local t=db.targets[i]; if t then local r=runtime[t.name]; local y=5+j; put(sx,y,(i==selected and '> ' or '  ')..t.name, r and r.online and colors.white or colors.gray); hits[#hits+1]={x=sx,y=y,n=w-sx+1,fn=function() selected=i end} end end
 local y=h-10; local t=db.targets[selected]; if t then local p=t.last; local r=runtime[t.name]; put(sx,y,t.name,colors.purple); put(sx,y+1,r and r.online and 'TRACKING' or 'NO SIGNAL',r and r.online and colors.lime or colors.orange); if p then put(sx,y+2,('X %.1f'):format(p.x)); put(sx,y+3,('Y %.1f'):format(p.y)); put(sx,y+4,('Z %.1f'):format(p.z)); put(sx,y+5,p.dim,colors.lightGray); put(sx,y+6,('SPEED %.1f b/s'):format(r and r.online and r.speed or 0)); end end
 button(2,h-1,' ZOOM + ',function() db.range=math.max(256000,db.range/2); save() end); button(12,h-1,' ZOOM - ',function() db.range=math.min(33554432,db.range*2); save() end); button(sx,h-2,' PREV ',function() page=math.max(1,page-1) end); button(sx+8,h-2,' NEXT ',function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end); put(23,h-1,'RANGE '..range..'b',colors.lightGray)
end
local logo={{19,0,3},{20,1,2},{19,2,3},{18,3,4},{17,4,8},{16,5,9},{15,6,11},{14,7,8},{24,7,2},{14,8,8},{23,8,5},{13,9,9},{23,9,6},{13,10,9},{23,10,6},{13,11,9},{24,11,5},{13,12,4},{18,12,4},{25,12,4},{13,13,4},{18,13,4},{25,13,4},{13,14,4},{18,14,4},{25,14,4},{13,15,4},{18,15,4},{25,15,4},{8,16,3},{13,16,4},{18,16,4},{25,16,4},{31,16,3},{8,17,3},{13,17,4},{18,17,4},{25,17,4},{31,17,3},{7,18,4},{13,18,4},{18,18,4},{25,18,4},{31,18,4},{6,19,5},{13,19,4},{18,19,4},{25,19,4},{31,19,5},{5,20,6},{13,20,4},{18,20,4},{25,20,4},{31,20,6},{4,21,7},{13,21,4},{20,21,2},{25,21,4},{31,21,7},{133,21,3},{141,21,3},{4,22,7},{13,22,4},{20,22,2},{25,22,4},{31,22,7},{133,22,4},{140,22,4},{4,23,7},{13,23,4},{20,23,2},{25,23,4},{31,23,7},{133,23,4},{140,23,4},{4,24,7},{13,24,4},{19,24,3},{25,24,4},{31,24,7},{133,24,4},{140,24,3},{3,25,8},{13,25,4},{19,25,4},{25,25,4},{31,25,7},{134,25,3},{139,25,3},{2,26,6},{9,26,1},{13,26,16},{31,26,2},{34,26,4},{135,26,2},{139,26,3},{3,27,5},{13,27,16},{34,27,4},{57,27,4},{135,27,7},{4,28,4},{13,28,16},{34,28,4},{55,28,9},{70,28,9},{83,28,6},{96,28,12},{116,28,11},{134,28,9},{3,29,5},{12,29,18},{34,29,4},{52,29,15},{70,29,10},{84,29,6},{96,29,12},{116,29,12},{132,29,13},{3,30,5},{11,30,6},{19,30,3},{23,30,8},{34,30,4},{51,30,6},{62,30,5},{70,30,5},{76,30,5},{85,30,3},{98,30,3},{103,30,6},{116,30,4},{123,30,4},{131,30,6},{138,30,8},{3,31,5},{9,31,8},{20,31,2},{24,31,8},{34,31,4},{51,31,5},{63,31,5},{71,31,4},{76,31,5},{85,31,3},{98,31,3},{104,31,5},{116,31,4},{123,31,4},{130,31,7},{138,31,9},{2,32,6},{9,32,8},{20,32,2},{25,32,8},{34,32,4},{51,32,4},{64,32,5},{71,32,4},{77,32,4},{85,32,3},{98,32,3},{104,32,5},{116,32,3},{123,32,4},{129,32,4},{135,32,2},{138,32,10},{3,33,5},{9,33,8},{20,33,2},{25,33,8},{34,33,4},{50,33,4},{65,33,4},{71,33,4},{77,33,4},{85,33,3},{98,33,3},{104,33,5},{116,33,3},{123,33,4},{129,33,4},{135,33,2},{138,33,5},{144,33,4},{4,34,13},{20,34,2},{25,34,13},{50,34,4},{65,34,4},{71,34,4},{77,34,4},{85,34,3},{98,34,3},{106,34,4},{115,34,4},{123,34,4},{128,34,4},{135,34,2},{138,34,5},{145,34,4},{3,35,14},{20,35,2},{25,35,13},{50,35,3},{65,35,4},{71,35,4},{76,35,5},{85,35,3},{98,35,3},{106,35,4},{115,35,3},{123,35,4},{128,35,4},{135,35,2},{139,35,4},{145,35,4},{3,36,14},{20,36,2},{25,36,13},{50,36,2},{65,36,4},{71,36,4},{76,36,5},{85,36,3},{98,36,3},{106,36,5},{114,36,4},{123,36,4},{128,36,4},{135,36,2},{139,36,4},{145,36,4},{3,37,9},{13,37,4},{20,37,2},{25,37,13},{50,37,2},{65,37,4},{71,37,10},{85,37,3},{98,37,3},{106,37,5},{114,37,4},{123,37,4},{128,37,4},{135,37,2},{139,37,4},{145,37,4},{3,38,9},{13,38,4},{20,38,2},{25,38,13},{50,38,2},{65,38,4},{71,38,4},{77,38,5},{85,38,3},{98,38,3},{107,38,4},{114,38,2},{123,38,4},{128,38,4},{135,38,2},{138,38,5},{145,38,4},{2,39,10},{13,39,4},{18,39,4},{25,39,13},{50,39,3},{65,39,4},{71,39,4},{78,39,4},{85,39,3},{98,39,3},{107,39,4},{113,39,3},{123,39,4},{128,39,4},{135,39,2},{138,39,5},{145,39,4},{2,40,10},{13,40,4},{18,40,4},{25,40,14},{50,40,4},{65,40,4},{71,40,4},{79,40,3},{85,40,3},{98,40,3},{108,40,8},{123,40,4},{128,40,4},{135,40,2},{138,40,5},{145,40,4},{1,41,11},{13,41,4},{18,41,4},{25,41,16},{50,41,4},{65,41,4},{71,41,4},{80,41,2},{85,41,3},{98,41,3},{108,41,7},{123,41,4},{129,41,3},{135,41,2},{139,41,4},{144,41,4},{0,42,12},{13,42,4},{18,42,4},{25,42,16},{50,42,4},{64,42,4},{71,42,4},{80,42,2},{85,42,3},{98,42,3},{108,42,7},{123,42,4},{129,42,4},{135,42,2},{139,42,4},{144,42,4},{0,43,5},{8,43,9},{18,43,4},{25,43,9},{36,43,5},{51,43,4},{64,43,4},{71,43,4},{79,43,3},{85,43,3},{94,43,1},{98,43,3},{110,43,5},{123,43,4},{129,43,8},{139,43,9},{0,44,5},{8,44,9},{18,44,4},{25,44,9},{36,44,5},{51,44,4},{56,44,1},{62,44,6},{71,44,4},{78,44,4},{85,44,3},{92,44,3},{98,44,3},{110,44,4},{123,44,4},{130,44,7},{139,44,8},{0,45,6},{8,45,9},{18,45,4},{25,45,8},{36,45,5},{51,45,7},{61,45,6},{70,45,5},{77,45,6},{85,45,3},{91,45,5},{98,45,3},{110,45,4},{123,45,4},{131,45,6},{138,45,8},{1,46,7},{9,46,8},{18,46,4},{25,46,8},{34,46,7},{53,46,13},{69,46,12},{82,46,14},{97,46,5},{110,46,4},{122,46,6},{132,46,13},{1,47,7},{9,47,8},{18,47,4},{25,47,7},{34,47,7},{55,47,8},{70,47,3},{74,47,3},{82,47,12},{97,47,3},{111,47,2},{121,47,7},{135,47,8},{2,48,6},{10,48,21},{34,48,6},{55,48,7},{71,48,2},{75,48,2},{83,48,11},{97,48,2},{111,48,1},{122,48,6},{135,48,8},{2,49,6},{10,49,20},{34,49,6},{135,49,8},{1,50,7},{12,50,17},{34,50,7},{135,50,8},{1,51,7},{13,51,16},{33,51,8},{135,51,8},{2,52,7},{13,52,4},{18,52,6},{25,52,4},{33,52,7},{134,52,2},{139,52,3},{3,53,7},{13,53,4},{18,53,5},{25,53,4},{32,53,7},{135,53,1},{140,53,2},{5,54,6},{13,54,4},{18,54,4},{25,54,4},{31,54,6},{8,55,3},{12,55,5},{18,55,4},{25,55,4},{31,55,3},{10,56,7},{18,56,4},{25,56,5},{11,57,6},{18,57,4},{25,57,5},{12,58,5},{18,58,4},{25,58,5},{14,59,8},{24,59,3},{15,60,7},{23,60,4},{16,61,6},{24,61,2},{18,62,4},{18,63,4},{18,64,4},{18,65,3},{18,66,3},{18,67,3}}
local logoW,logoH=149,68
local busy=false
local function deployment(nick,mode)
 if mode=='return' then
  local p=db.returnPosition
  if not p then return false,'No return position' end
  local ok,out=commands.exec(('execute in %s run tp KORPS23 %.4f %.4f %.4f'):format(p.dim,p.x,p.y,p.z))
  if not ok then return false,table.concat(out or {},' ') end
  if p.mode then commands.exec('gamemode '..p.mode..' KORPS23') end
  db.returnPosition=nil; save(); return true,'Returned'
 end
 local found
 for _,t in ipairs(db.targets) do if t.name:lower()==nick:lower() then found=t; break end end
 if not found or not found.name:match('^[%w_]+$') then return false,'Invalid target' end
 local pos=query('KORPS23','Pos'); local dim=query('KORPS23','Dimension')
 local x,y,z
 if pos then x,y,z=pos:match('%[([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?%]') end
 dim=dim and dim:match('([%w_.-]+:[%w_./-]+)')
 if not tonumber(x) or not tonumber(y) or not tonumber(z) or not dim then return false,'Cannot save operator position' end
 local previous
 for _,m in ipairs({'survival','creative','adventure','spectator'}) do
  if commands.exec('execute if entity @a[name=KORPS23,gamemode='..m..']') then previous=m; break end
 end
 local command='tp KORPS23 '..found.name
 if mode=='5' or mode=='10' then command='execute at '..found.name..' rotated ~ 0 positioned ^ ^ ^-'..mode..' if block ~ ~ ~ minecraft:air if block ~ ~1 ~ minecraft:air unless block ~ ~-1 ~ minecraft:air run tp KORPS23 ~ ~ ~' end
 local ok,out=commands.exec(command)
 if not ok then return false,'Teleport failed: '..table.concat(out or {},' ') end
 local p=db.returnPosition or {x=tonumber(x),y=tonumber(y),z=tonumber(z),dim=dim,mode=previous}
 p.deadline=os.epoch('utc')+(db.deploySeconds or 60)*1000
 db.returnPosition=p; save()
 if db.autoSpectator~=false and previous and previous~='spectator' then
  local spec=commands.exec('gamemode spectator KORPS23')
  if not spec then return true,'Teleported; spectator failed; return scheduled' end
 end
 return true,'Deployment complete'
end
local function deployTimer()
 while true do
  local p=db.returnPosition
  if not busy and p and p.deadline and os.epoch('utc')>=p.deadline then
   busy=true; local ok=pcall(deployment,'','return'); busy=false
  end
  sleep(1)
 end
end
local function radarTargets()
 local list,seen={},{}
 if tab~='GLOBAL' then
  for _,t in ipairs(db.targets) do list[#list+1]=t; seen[t.name]=true end
 end
 local names={}
 for name,t in pairs(roster) do
  local localContact=tab=='LOCAL' and t.last.dim==(db.dimension or 'minecraft:overworld') and
   (t.last.x-db.origin.x)^2+(t.last.z-db.origin.z)^2<=db.range^2
  if not seen[name] and (t.member or localContact) then names[#names+1]=name end
 end
 table.sort(names)
 for _,name in ipairs(names) do list[#list+1]=roster[name] end
 return list
end

local function native()
 local targets=radarTargets()
 selected=math.min(selected,math.max(1,#targets))
 local W,H=db.gpu.width,db.gpu.height; local scale=H/810
 local function rect(x,y,w,h,r,g,b) gpu.fillRect(id,math.floor(x),math.floor(y),math.max(1,math.floor(w)),math.max(1,math.floor(h)),r,g,b) end
 local function txt(x,y,v,size,r,g,b) gpu.drawText(id,tostring(v),math.floor(x),math.floor(y),r or 225,g or 225,b or 230,'DejaVu Sans Mono',math.max(8,math.floor(size*scale)),'plain') end
 local function line(x,y,a,b,r,g,bl) local n=math.max(1,math.ceil(math.max(math.abs(a-x),math.abs(b-y))/3)); for i=0,n do rect(x+(a-x)*i/n,y+(b-y)*i/n,3,3,r,g,bl) end end
 local function brand(x,y,k) for _,v in ipairs(logo) do rect(x+v[1]*k,y+v[2]*k,v[3]*k,k,205,210,218) end end
 local mw,mh=physical.getSize(); hits={}
 local function hit(x,y,w,h,fn) hits[#hits+1]={x=math.floor(x/W*mw)+1,y=math.floor(y/H*mh)+1,n=math.ceil(w/W*mw)+1,hh=math.ceil(h/H*mh)+1,fn=fn} end
 local function btn(x,y,w,h,label,fn) rect(x,y,w,h,58,24,57); rect(x,y,w,3,153,83,192); txt(x+12,y+8,label,23,226,178,245); hit(x,y,w,h,fn) end
 gpu.clear(id,13,8,20); rect(0,0,W,100*scale,34,15,38); rect(0,98*scale,W,2,170,93,220); brand(24,8*scale,math.min(1.25*scale,80*scale/logoH)); txt(W*.22,18*scale,'OMNIS / VIGILANCIA',38,212,154,247); txt(W*.22,62*scale,'OBLIVIO / CENTRAL BELLADONNA',19,160,145,155)
 local count=0; for _,t in ipairs(targets) do if runtime[t.name] and runtime[t.name].online then count=count+1 end end
 txt(W*.78,32*scale,(radarBridge and 'KUBEJS  ' or 'NATIVO  ')..count..'/'..#targets,26,90,220,155)
 local top=115*scale; local bottom=H-80*scale; local split=W*.61; local cx=split*.5; local cy=(top+bottom)/2; local rad=math.min(split*.42/2.02,(bottom-top)*.43); local aspect=2.02
 rect(12,top,split-24,bottom-top,19,12,29); rect(split,top,W-split-12,bottom-top,25,14,33); rect(12,top,split-24,3,119,57,139); rect(split,top,W-split-12,3,119,57,139); rect(split,top,3,bottom-top,76,40,93)
 local target=targets[selected]; local origin=db.origin; local dimension=db.dimension or 'minecraft:overworld'; if follow and target and target.last then origin=target.last; dimension=origin.dim end
 if tab~='GLOBAL' then
 for j=1,4 do for i=0,47 do local a=i*math.pi/24; local b=a+math.pi/24; line(cx+math.cos(a)*rad*aspect*j/4,cy+math.sin(a)*rad*j/4,cx+math.cos(b)*rad*aspect*j/4,cy+math.sin(b)*rad*j/4,77,47,103) end end
 for j=0,7 do local a=j*math.pi/4; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,51,32,73) end
 txt(cx-8,cy-rad-30*scale,'N',22); txt(cx-8,cy+rad+8,'S',22); txt(cx-rad*aspect-30,cy,'W',22); txt(cx+rad*aspect+12,cy,'E',22)
 local function project(p) local x,z=(p.x-origin.x)/db.range,(p.z-origin.z)/db.range; local d=math.sqrt(x*x+z*z); if d>1 then x,z=x/d,z/d end; return cx+x*rad*aspect,cy+z*rad,d end
 for i,t in ipairs(targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online and p.dim==dimension then local tr=trails[t.name] or {}; local ax,ay; for _,v in ipairs(tr) do if v.dim==dimension then local x,y=project(v); if ax then line(ax,ay,x,y,100,58,134) end; ax,ay=x,y end end; local x,y,d=project(p); rect(x-5,y-5,10,10,d>1 and 202 or 190,109,244); if i==selected then rect(x-12,y-12,24,2,241,201,253); rect(x-12,y+12,24,2,241,201,253) end; txt(math.min(x+14,split-220),y-20,displayName(t),20,212,166,240) end end
 local other=0
 for _,t in ipairs(targets) do local p=t.last; local rr=runtime[t.name]; if p and rr and rr.online and p.dim~=dimension then other=other+1; if other<=12 then txt(28,top+45*scale+other*25*scale,displayName(t)..' / '..p.dim,17,190,150,170) end end end
 txt(28,top+12,'LIVE RADAR / '..dimension,22,185,128,219); txt(28,bottom-35*scale,'RANGE '..db.range..' BLOCKS',20)
 else
  txt(28,top+15,'OBLIVIO / REDE GLOBAL',32,207,152,246)
  local counts,dimensions={},{}
  for _,t in ipairs(targets) do
   local dim=t.last.dim
   if not counts[dim] then dimensions[#dimensions+1]=dim end
   counts[dim]=(counts[dim] or 0)+1
  end
  table.sort(dimensions)
  for i=1,math.min(#dimensions,math.floor((bottom-top-70*scale)/(37*scale))) do
   local dim=dimensions[i]
   txt(32,top+(34+i*37)*scale,counts[dim]..'  '..dim,24)
  end
 end
 local sx=split+24; txt(sx,top+12,tab=='GLOBAL' and 'MEMBROS / GLOBAL' or 'RASTREAMENTO / XYZ',27,212,154,247)
 local rows=math.max(1,math.floor((bottom-top-55*scale)/(76*scale)))
 page=math.min(page,math.max(1,math.ceil(#targets/rows)))
 for j=1,rows do
  local i=(page-1)*rows+j; local t=targets[i]
  if t then
   local y=top+(50+(j-1)*76)*scale; local rr=runtime[t.name]; local online=rr and rr.online
   rect(sx,y,W-sx-30,70*scale,43,23,51)
   if i==selected then rect(sx,y,3,70*scale,174,107,221) end
   txt(sx+10,y+3,displayName(t),25)
   txt(W-230*scale,y+3,online and (function() local live=roster[t.name]; local state=live and controlStatus and controlStatus(live.uuid); return state and state~='AVAILABLE' and state or rr.state or 'LIVE' end)() or 'OFFLINE',20,online and 80 or 180,online and 220 or 110,120)
   if t.last then
    txt(sx+10,y+27*scale,('X %.0f  Y %.0f  Z %.0f'):format(t.last.x,t.last.y,t.last.z),23)
    txt(sx+10,y+49*scale,t.last.dim..(online and t.last.dim==dimension and (' / %.0f b'):format(math.sqrt((t.last.x-origin.x)^2+(t.last.z-origin.z)^2)) or ''),17,155,145,155)
   end
   hit(sx,y,W-sx-30,70*scale,function() selected=i end)
  end
 end
 local bw=W/7
 local labels={'ZOOM +','ZOOM -','LOCAL',tab=='GLOBAL' and 'RADAR' or 'GLOBAL',follow and 'SEGUINDO' or 'SEGUIR','ANT','PROX'}
 local actions={
  function() db.range=math.max(32,db.range/2); save() end,
  function() db.range=math.min(33554432,db.range*2); save() end,
  function() db.range=256; follow=false; tab='LOCAL'; selected=1; page=1; save() end,
  function() tab=tab=='GLOBAL' and 'RADAR' or 'GLOBAL'; selected=1; page=1 end,
  function() follow=not follow; tab='RADAR' end,
  function() page=math.max(1,page-1) end,
  function() page=math.min(math.max(1,math.ceil(#targets/rows)),page+1) end
 }
 for i=1,#labels do btn((i-1)*bw+5,H-65*scale,bw-10,55*scale,labels[i],actions[i]) end
 gpu.updateDisplay(id)
end

local function render()
 sleep(3)
 local retry, lastFrame=0,nil
 while true do
  if not gpu and db.gpu and os.clock()>=retry then retry=os.clock()+5; bind() end
  if gpu then
   mon=virtual
   local parts={tostring(gpu),radarRevision,tab,page,selected,tostring(follow),db.range,
    db.origin.x,db.origin.z,db.dimension or '',db.gpu.width,db.gpu.height}
   for _,t in ipairs(db.targets) do parts[#parts+1]=displayName(t) end
   if controlStatus then
    for name,t in pairs(roster) do
     local status=controlStatus(t.uuid)
     if status~='AVAILABLE' then parts[#parts+1]=name..status end
    end
   end
   local frame=table.concat(parts,'|')
   if frame~=lastFrame then
    local ok,err=pcall(native)
    if ok then lastFrame=frame else gpuError=tostring(err); gpu=nil; hits={} end
   end
  else
   lastFrame=nil
   physical.setBackgroundColor(colors.black); physical.clear()
   physical.setCursorPos(1,1); physical.setTextColor(colors.purple)
   physical.write('DIRECTGPU OFFLINE - see gpu-status'); hits={}
  end
  sleep(0.25)
 end
end
local function touch() while true do local _,side,x,y=os.pullEvent('monitor_touch'); if side==peripheral.getName(physical) then for _,b in ipairs(hits) do if y>=b.y and y<b.y+(b.hh or 1) and x>=b.x and x<b.x+b.n then b.fn(); break end end end end end
local signalBars={}
local function signalWorker()
 while true do
  for n,m in pairs(signalBars) do
   if os.epoch('utc')>=m.deadline then signalBars[n]=nil
   else commands.exec('title '..n..' actionbar '..m.payload) end
  end
  sleep(1)
 end
end
-- VESPER member-control state lives on OMNIS, never in the pocket.
db.vesper=type(db.vesper)=='table' and db.vesper or {}
local control=db.vesper
for _,key in ipairs({'locks','fusion','technology'}) do
 if type(control[key])~='table' then control[key]={} end
end
local PARALYSIS='synthmod:paralisia'
local BLEEDING='legendary_monsters:bleeding'
local SYMBIOSIS_HEALTH_RESERVE=4
local SYMBIOSIS_LORE={
 'Isto é tecnologia Oblivio.',
 'Impossível destruir. Impossível remover.',
 'Você será eternamente leal à Oblivio e ao ZERO.'
}
local function uuidSelector(uuid,extra)
 if type(uuid)~='string' or not uuid:match('^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$') then return nil end
 local raw=uuid:gsub('-','')
 local parts={}
 for i=1,32,8 do
  local v=tonumber(raw:sub(i,i+7),16)
  parts[#parts+1]=string.format('%.0f',v>=2147483648 and v-4294967296 or v)
 end
 return '@a[nbt={UUID:[I;'..table.concat(parts,',')..']},limit=1'..(extra or '')..']'
end
local function memberExec(uuid,cmd,damageable)
 local selector=uuidSelector(uuid,damageable and ',gamemode=!creative,gamemode=!spectator' or nil)
 if not selector then return false,{} end
 return commands.exec('execute as '..selector..' at @s run '..cmd)
end
local function isOnline(uuid,damageable)
 local selector=uuidSelector(uuid,damageable and ',gamemode=!creative,gamemode=!spectator' or nil)
 return selector and commands.exec('execute if entity '..selector) or false
end
local function numberData(uuid,key)
 local ok,out=memberExec(uuid,'data get entity @s '..key)
 if not ok then return nil end
 for _,ln in ipairs(out or {}) do
  local v=tonumber(ln:match(':%s*([%+%-%.%deE]+)[fFdDbBsSlL]?%s*$'))
  if v and v==v and math.abs(v)<100000000 then return v end
 end
end
local function validItemId(id)
 return type(id)=='string' and #id<=160 and id:match('^[a-z0-9_.%-]+:[a-z0-9_./%-]+$')~=nil
end
local equipment={
 {'HELMET','Inventory[{Slot:103b}]','armor.head'},
 {'CHESTPLATE','Inventory[{Slot:102b}]','armor.chest'},
 {'LEGGINGS','Inventory[{Slot:101b}]','armor.legs'},
 {'BOOTS','Inventory[{Slot:100b}]','armor.feet'},
 {'MAIN HAND','SelectedItem'},
 {'OFF HAND','Inventory[{Slot:-106b}]'}
}
local function itemId(selector,path)
 local ok,out=commands.exec('data get entity '..selector..' '..path..'.id')
 if not ok then return nil end
 for _,ln in ipairs(out or {}) do
  local id=ln:match("[\"']([a-z0-9_.%-]+:[a-z0-9_./%-]+)[\"']%s*$") or ln:match('([a-z0-9_.%-]+:[a-z0-9_./%-]+)%s*$')
  if validItemId(id) and id~='minecraft:air' then return id end
 end
end
local zoeArmor={}
local zoeBySlot={['armor.head']={},['armor.chest']={},['armor.legs']={},['armor.feet']={}}
for _,set in ipairs({'aristocrat','diaspora','insomnia','marshdart','scorpion','sentress','tyrant'}) do
 for slot,part in pairs({['armor.head']='helmet',['armor.chest']='chestplate',['armor.legs']='leggings',['armor.feet']='boots'}) do
  local id='zoe:'..set..'_'..part
  zoeArmor[id]=true
  local ids=zoeBySlot[slot]
  ids[#ids+1]=id
 end
end
for _,color in ipairs({'blue','flame','green','pink','red','sun'}) do
 local id='zoe:'..color..'light_helmet'
 zoeArmor[id]=true
 local ids=zoeBySlot['armor.head']
 ids[#ids+1]=id
end
local function equippedPath(slot,id)
 return slot[2]:sub(1,-3)..',id:"'..id..'"}]'
end
local function technologyArmor(uuid)
 local pieces={}
 local selector=uuidSelector(uuid)
 if not selector then return pieces end
 for _,slot in ipairs(equipment) do
  if slot[3] then
   local item=itemId(selector,slot[2])
   if item and (zoeArmor[item] or control.technology[item]==true or
      commands.exec('execute if data entity '..selector..' '..slot[2]..'.tag{oblivio_technology:1b}')) then
    pieces[slot[3]]=item
   else
    -- Match the registered item ID in the slot directly, without parsing chat feedback.
    for _,id in ipairs(zoeBySlot[slot[3]]) do
     if commands.exec('execute if data entity '..selector..' '..equippedPath(slot,id)) then
      pieces[slot[3]]=id
      break
     end
    end
   end
  end
 end
 return pieces
end
local function armorStillEquipped(uuid,original)
 if type(original)~='table' or not next(original) then return false end
 for _,slot in ipairs(equipment) do
  local id=slot[3] and original[slot[3]]
  if id and (not validItemId(id) or not memberExec(uuid,'execute if data entity @s '..equippedPath(slot,id))) then
   return false
  end
 end
 return true
end
local function bindArmor(uuid,pieces)
 local bound,failed=0,0
 local tag='omnis_binding_'..uuid:gsub('-','')
 -- Stage vertically away from the wearer while keeping the stand in the same chunk.
 local stand='@e[type=minecraft:armor_stand,tag='..tag..',distance=..80,limit=1,sort=nearest]'
 local equipSounds={
  aristocrat='block.wool.place',
  diaspora='item.armor.equip_chain',
  insomnia='item.armor.equip_leather',
  marshdart='item.armor.equip_chain',
  scorpion='item.armor.equip_elytra',
  sentress='item.armor.equip_chain',
  tyrant='item.armor.equip_netherite'
 }
 local function cleanStand()
  memberExec(uuid,'item replace entity '..stand..' weapon.mainhand with minecraft:air')
  -- Only remove an empty stand so a staged copy cannot drop on the ground.
  memberExec(uuid,'execute as '..stand..
   ' unless data entity @s HandItems[0].id unless data entity @s HandItems[1].id run kill @s')
 end
 cleanStand()
 local ready=memberExec(uuid,'summon minecraft:armor_stand ~ ~-64 ~ {Tags:["'..tag..
  '"],Invisible:1b,Invulnerable:1b,Marker:1b,NoGravity:1b,Silent:1b}',true)
 local item='HandItems[0]'
 local enchant='{id:"minecraft:binding_curse",lvl:1s}'
 for _,slot in ipairs(equipment) do
  local id=slot[3] and pieces[slot[3]]
  if validItemId(id) then
   local itemPath=equippedPath(slot,id)
   local copied=ready and memberExec(uuid,'execute if data entity @s '..itemPath..
    ' run item replace entity '..stand..' weapon.mainhand from entity @s '..slot[3],true)
   local ok=false
   if copied then
    local modify='data modify entity '..stand..' '..item..'.tag'
    local name="'"..textutils.serializeJSON({text='Tecnologia Oblivio',color='red',italic=true}).."'"
    memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag run '..modify..' set value {}')
    memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag.display run '..modify..'.display set value {}')
    memberExec(uuid,modify..'.display.Name set value '..name)
    local lorePath=item..'.tag.display.Lore'
    memberExec(uuid,'execute unless data entity '..stand..' '..lorePath..' run '..modify..'.display.Lore set value []')
    for _,line in ipairs(SYMBIOSIS_LORE) do
     local lore="'"..textutils.serializeJSON({text=line,color='red',italic=true}).."'"
     memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag.display{Lore:['..lore..
      ']} run '..modify..'.display.Lore append value '..lore)
    end
    memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag.Enchantments run '..modify..'.Enchantments set value []')
    memberExec(uuid,'execute unless data entity '..stand..' '..item..
     '.tag.Enchantments[{id:"minecraft:binding_curse"}] run '..modify..'.Enchantments append value '..enchant)
    memberExec(uuid,modify..'.oblivio_symbiosis set value 1b')
    memberExec(uuid,modify..'.Unbreakable set value 1b')
    ok=memberExec(uuid,'execute if data entity @s '..itemPath..' if data entity '..stand..' '..item..
     '.tag{oblivio_symbiosis:1b,Unbreakable:1b,display:{Name:'..name..'},Enchantments:[{id:"minecraft:binding_curse"}]} run item replace entity @s '..
     slot[3]..' from entity '..stand..' weapon.mainhand',true)
   end
   if ok then
    bound=bound+1
    local sound=equipSounds[id:match('^zoe:([a-z]+)_') or ''] or 'item.armor.equip_generic'
    memberExec(uuid,'stopsound @a[distance=..16] player minecraft:'..sound)
   else failed=failed+1 end
  end
 end
 if ready then cleanStand() end
 if bound>0 then
  memberExec(uuid,'playsound mekanism:tile.machine.precision_sawmill player @a[distance=..16] ~ ~ ~ 2.5 0.55')
 end
 return bound,failed
end
local function alert(uuid,title,subtitle,color,seconds)
 memberExec(uuid,'title @s times 5 '..(seconds*20)..' 5')
 memberExec(uuid,'title @s subtitle '..textutils.serializeJSON({text=subtitle,color='white'}))
 memberExec(uuid,'title @s title '..textutils.serializeJSON({text=title,color=color,bold=true}))
end
local function actionBar(uuid,msg,color)
 memberExec(uuid,'title @s actionbar '..textutils.serializeJSON({text=msg,color=color,bold=true}))
end
local function dispatchStored(uuid,channel,payload)
 if not uuidSelector(uuid) then return false,{'INVALID HUD TARGET'} end
 local key='p'..uuid:gsub('-','')
 local storage='storage oblivio:'..channel..' '..key
 local json=textutils.serializeJSON(payload)
 local literal="'"..json:gsub("\\","\\\\"):gsub("'","\\'").."'"
 if commands.exec('data modify '..storage..' set value '..literal) then
  memberExec(uuid,'kubejs custom_command '..channel)
  -- The KubeJS handler consumes this entry only after issuing the Painter update.
  if commands.exec('execute unless data '..storage) then return true,{} end
  if channel=='vesper_puppet' then
   local _,lines=commands.exec('data get '..storage)
   commands.exec('data remove '..storage)
   for _,line in ipairs(lines or {}) do
    local code=line:match('PUPPET_ERROR_([A-Z_]+)')
    if code then return false,{code:gsub('_',' ')} end
   end
   return false,{'PUPPET SCRIPT DID NOT RESPOND'}
  end
 end
 commands.exec('data remove '..storage)
 return false,{'SERVER SCRIPT DID NOT ACCEPT REQUEST'}
end
local function painterHud(uuid,command,payload)
 local ok,out=dispatchStored(uuid,'vesper_hud',payload)
 if ok then return ok,out end
 return memberExec(uuid,command..' '..textutils.serializeJSON(payload))
end
local function procedureHud(uuid,mode,remaining)
 return painterHud(uuid,'vesper_hud_status',{mode=mode,remaining=remaining})
end
local function failure(err) return {ok=false,error=err} end
local function result(msg) return {ok=true,message=msg} end
controlStatus=function(uuid)
 local lock=control.locks[uuid]
 if lock then
  if lock.release then return 'RELEASE PENDING' end
  return lock.deadline and 'INCAPACITATED' or 'PARALYZED'
 end
 if control.fusion[uuid] then
  return control.fusion[uuid].finished and 'CLEANUP PENDING' or 'SYMBIOSIS'
 end
 return 'AVAILABLE'
end
local function listLocks()
 local names={}
 for uuid,lock in pairs(control.locks) do
  if uuidSelector(uuid) and type(lock)=='table' then
   names[#names+1]={id=uuid,label=lock.label or uuid,status=controlStatus(uuid)}
  end
 end
 table.sort(names,function(a,b) return tostring(a.label)<tostring(b.label) end)
 return names
end
local function releaseLock(uuid)
 local lock=control.locks[uuid]
 if not lock then return failure('NO ACTIVE PARALYSIS') end
 lock.release=true; save()
 if isOnline(uuid) then
  -- An absent effect also causes /effect clear to report false; no reapply after release.
  memberExec(uuid,'effect clear @s '..PARALYSIS)
  control.locks[uuid]=nil; save()
  if not procedureHud(uuid,'release') then actionBar(uuid,'VESPER / RESTRICAO LIBERADA','light_purple') end
  return result('MEMBER RELEASED')
 end
 return result('RELEASE QUEUED / OFFLINE')
end
local function fusionFinish(uuid,state,completed)
 state.finished=true; state.completed=false
 if isOnline(uuid) then
  if completed then
   local bound,failed=bindArmor(uuid,state.armor)
   if bound>0 and failed==0 then
    if not procedureHud(uuid,'complete') then
     alert(uuid,'SIMBIOSE COMPLETA','Ligamento aplicado a '..bound..' peca(s).','#D28AFF',3)
    end
   else
    control.lastError=('SYMBIOSIS ARMOR / %d APPLIED / %d FAILED'):format(bound,failed)
    if not procedureHud(uuid,'partial') then
     actionBar(uuid,('VESPER / LIGAMENTO %d APLICADO, %d FALHOU'):format(bound,failed),'yellow')
    end
   end
  elseif not procedureHud(uuid,'interrupt') then
   actionBar(uuid,'VESPER / SIMBIOSE INTERROMPIDA','yellow')
  end
  control.fusion[uuid]=nil
 end
 save()
end
local function serviceControl()
 local now=os.epoch('utc')
 for uuid,l in pairs(control.locks) do
  if uuidSelector(uuid) and type(l)=='table' then
   if l.release then
    if isOnline(uuid) then releaseLock(uuid) end
   elseif l.deadline then
    if now>=l.deadline then releaseLock(uuid) end
   elseif isOnline(uuid) then
    -- Infinite duration survives a central outage; this restores removal by milk or respawn.
    memberExec(uuid,'effect give @s '..PARALYSIS..' infinite 0 true')
    procedureHud(uuid,'lock')
   end
  end
 end
 for uuid,s in pairs(control.fusion) do
  if uuidSelector(uuid) and type(s)=='table' and type(s.deadline)=='number' then
   if s.finished then
    if isOnline(uuid) then fusionFinish(uuid,s,false) end
   elseif not isOnline(uuid,true) or not armorStillEquipped(uuid,s.armor) then fusionFinish(uuid,s,false)
   else
    local hp=numberData(uuid,'Health')
    if not hp or hp<=0 then
     fusionFinish(uuid,s,false)
    elseif now>=s.deadline then
     fusionFinish(uuid,s,true)
    else
     if now>=(s.nextPulse or 0) then
      s.nextPulse=now+1000
      -- A 20-tick pulse shows the effect without reaching its 30-tick damage interval.
      memberExec(uuid,'effect give @s '..BLEEDING..' 1 0 false',true)
      if hp>=SYMBIOSIS_HEALTH_RESERVE+1 then memberExec(uuid,'damage @s 1 minecraft:magic',true) end
     end
     local remaining=math.max(0,math.ceil((s.deadline-os.epoch('utc'))/1000))
     if not procedureHud(uuid,'fusion',remaining) then
      actionBar(uuid,('VESPER / SIMBIOSE %02ds'):format(remaining),'light_purple')
     end
    end
   end
  end
 end
end
local function executeControl(op,member)
 local uuid=member.id
 if op=='release' then return releaseLock(uuid) end
 if commands.exec('execute if entity '..uuidSelector(uuid,',tag=vesper_puppet_active')) then
  return failure('STOP PUPPET FIRST')
 end
 if op=='paralyze' then
  if control.locks[uuid] and not control.locks[uuid].release then return failure('MEMBER ALREADY PARALYZED') end
  if control.fusion[uuid] then return failure('SYMBIOSIS ACTIVE') end
  local previous=control.locks[uuid]
  control.locks[uuid]={label=member.label}; save()
  local ok=memberExec(uuid,'effect give @s '..PARALYSIS..' infinite 0 true')
  if not ok then control.locks[uuid]=previous; save(); return failure('PARALYSIS EFFECT FAILED') end
  if not procedureHud(uuid,'lock') then actionBar(uuid,'VESPER / CONTROLE MOTOR SUSPENSO','dark_purple') end
  return result('PARALYSIS ACTIVE')
 elseif op=='symbiosis' then
  if control.fusion[uuid] then return failure('SYMBIOSIS ALREADY ACTIVE') end
  if control.locks[uuid] then return failure('RELEASE MEMBER FIRST') end
  if not isOnline(uuid,true) then return failure('SURVIVAL / ADVENTURE ONLY') end
  local armor=technologyArmor(uuid)
  if not next(armor) then return failure('NO OBLIVIO ARMOR EQUIPPED') end
  local hp=numberData(uuid,'Health')
  if not hp or hp<=8 then return failure('HEALTH TOO LOW') end
  local started=os.epoch('utc')
  control.fusion[uuid]={label=member.label,deadline=started+15000,nextPulse=started+1000,armor=armor}; save()
  memberExec(uuid,'effect give @s '..BLEEDING..' 1 0 false',true)
  memberExec(uuid,'damage @s 1 minecraft:magic',true)
  if not procedureHud(uuid,'fusion',15) then
   alert(uuid,'SIMBIOSE INICIADA','A tecnologia esta se fundindo a sua pele e ossos.','#B44D8C',5)
  end
  return result('SYMBIOSIS / 15 SECONDS')
 elseif op=='down' then
  if control.fusion[uuid] or control.locks[uuid] then return failure('MEMBER UNDER PROCEDURE') end
  if not isOnline(uuid,true) then return failure('SURVIVAL / ADVENTURE ONLY') end
  local hp,absorption=numberData(uuid,'Health'),numberData(uuid,'AbsorptionAmount')
  -- Caido restores a fallen player to one health while awaiting revival.
  if not hp or not absorption or hp<=1 then return failure('HEALTH TOO LOW / POSSIBLY DOWNED') end
  -- Magic bypasses armor. Allow for vanilla Protection and Resistance together.
  local damage=math.ceil((hp+math.max(0,absorption)+1)*25)
  if not memberExec(uuid,'execute unless entity @s[nbt={Health:1.0f}] run damage @s '..damage..' minecraft:magic',true) then
   return failure('IMPACT DAMAGE NOT APPLIED')
  end
  if numberData(uuid,'Health')==1 then return result('IMPACT APPLIED / CHECK NATIVE DOWN') end
  return result('IMPACT APPLIED / DOWN NOT CONFIRMED')
 end
 return failure('INVALID OPERATION')
end

local function pocketServer()
 local file='omnis_pocket.cfg'
 while not fs.exists(file) do sleep(5) end
 local f=fs.open(file,'r'); local cfg=textutils.unserialize(f.readAll()); f.close()
 if type(cfg)~='table' or type(cfg.id)~='number' or type(cfg.token)~='string' or #cfg.token<16 or type(cfg.owner)~='string' or not cfg.owner:match('^[%w_]+$') then while true do sleep(60) end end
 local puppetOperators={cfg.owner}
 if cfg.owner=='OBLV09' then puppetOperators[2]='KORPS23'
 elseif cfg.owner=='KORPS23' then puppetOperators[2]='OBLV09' end
 local function allowedPuppetOperator(name)
  for _,operator in ipairs(puppetOperators) do if operator==name then return true end end
  return false
 end
 local function onlinePuppetOperators()
  local names={}
  for _,name in ipairs(puppetOperators) do
   if commands.exec('execute if entity @a[name='..name..',limit=1]') then names[#names+1]=name end
  end
  return names
 end
 local opened=false
 while not opened do
  for _,side in ipairs(peripheral.getNames()) do
   if peripheral.hasType(side,'modem') and peripheral.call(side,'isWireless') then rednet.open(side); opened=true end
  end
  if not opened then sleep(5) end
 end
 local function discoverPlayers(all)
  local names,seen={},{}
  local function collect(command,worldwide)
   local ok,out=commands.exec(command)
   if not ok then return end
   for _,line in ipairs(out or {}) do
    local a,b,c,d=line:match('%[I;%s*([%-%d]+),%s*([%-%d]+),%s*([%-%d]+),%s*([%-%d]+)%s*%]')
    if a then
     local hex=('%08x%08x%08x%08x'):format(tonumber(a)%4294967296,tonumber(b)%4294967296,tonumber(c)%4294967296,tonumber(d)%4294967296)
     local uuid=hex:sub(1,8)..'-'..hex:sub(9,12)..'-'..hex:sub(13,16)..'-'..hex:sub(17,20)..'-'..hex:sub(21)
     if not seen[uuid] then
      seen[uuid]=true
      local label=line:match('^(.-) has the following entity data:') or line:match('^(.-) possui') or line:match('^(.-) tem') or uuid
      local selector=uuidSelector(uuid)
      local status=controlStatus(uuid)
      if status=='AVAILABLE' and not all then
       if commands.exec('execute if entity '..uuidSelector(uuid,',tag=vesper_puppet_body')) then
        status='PUPPET_BODY'
       elseif commands.exec('execute if entity '..uuidSelector(uuid,',tag=vesper_puppet_active')) then
        status='PUPPET'
       elseif not commands.exec('execute if entity '..uuidSelector(uuid,',tag=oblivio_member')) then
        status='UNREGISTERED'
       end
      end
      names[#names+1]={id=uuid,label=label,status=status,selector=selector,worldwide=worldwide}
     end
    end
   end
  end
  if all then
   collect('execute as @a[tag=!oblivio,tag=!oblivio_member] run data get entity @s UUID',true)
  else
   collect('execute as @a[tag=oblivio_member] run data get entity @s UUID',true)
   collect('execute as @a[tag=oblivio,tag=!oblivio_member] run data get entity @s UUID',true)
   collect('execute at '..cfg.owner..' as @a[distance=..32,name=!'..cfg.owner..'] run data get entity @s UUID',false)
  end
  table.sort(names,function(a,b)
   if a.worldwide~=b.worldwide then return a.worldwide end
   if a.label~=b.label then return a.label:lower()<b.label:lower() end
   return a.id<b.id
  end)
  return names
 end
 local last=0
 local nextService=0
 while true do
  if os.epoch('utc')>=nextService then
   nextService=os.epoch('utc')+1000
   local ok,err=pcall(serviceControl)
   if not ok then control.lastError=tostring(err) end
  end
  local id,r=rednet.receive('omnis.signal.v1',0.25)
  if id==cfg.id and type(r)=='table' and r.token==cfg.token and type(r.seq)=='number' then
   local function handle()
    if r.op=='near' then return {ok=true,names=discoverPlayers()} end
    if r.op=='puppet_targets' then return {ok=true,names=discoverPlayers(true)} end
    if r.op=='puppet_operators' then return {ok=true,names=onlinePuppetOperators()} end
    if r.op=='puppet' then
     if not uuidSelector(r.target) then return failure('INVALID TARGET') end
     local action=r.action
     if action~='stop' and action~='step' and action~='body' and action~='guard' and action~='toy' then
      return failure('INVALID PUPPET ACTION')
     end
     if not isOnline(r.target) then return failure('MEMBER OFFLINE') end
     if action~='stop' then
      if not commands.exec('execute if entity '..uuidSelector(r.target,',tag=oblivio_member')) then
       return failure('OBLIVIO MEMBER TAG REQUIRED')
      end
      if control.locks[r.target] or control.fusion[r.target] then return failure('MEMBER UNDER PROCEDURE') end
     end
     if action=='toy' and r.victim~='all' and not uuidSelector(r.victim) then return failure('INVALID PUPPET VICTIM') end
     if action=='step' and (type(r.direction)~='string' or #r.direction>16) then return failure('INVALID PUPPET DIRECTION') end
     local operator=r.operator
     if operator==nil then operator=onlinePuppetOperators()[1] or cfg.owner end
     if not allowedPuppetOperator(operator) then return failure('PUPPET OPERATOR NOT AUTHORIZED') end
     local ok,errors=dispatchStored(r.target,'vesper_puppet',{action=action,owner=operator,
      victim=action=='toy' and r.victim or nil,direction=action=='step' and r.direction or nil})
     return ok and result('PUPPET / '..action:upper()) or failure(errors and errors[1] or 'PUPPET REQUEST REJECTED')
    end
    if r.op=='locks' then return {ok=true,names=listLocks()} end
    if r.op=='release' then
     if not uuidSelector(r.target) then return failure('INVALID TARGET') end
     return releaseLock(r.target)
    end
    if r.op=='paralyze' or r.op=='symbiosis' or r.op=='down' then
     for _,n in ipairs(discoverPlayers()) do
      if n.id==r.target then
       if not commands.exec('execute if entity '..uuidSelector(n.id,',tag=oblivio_member')) then
        return failure('OBLIVIO MEMBER TAG REQUIRED')
       end
       return executeControl(r.op,n)
      end
     end
     return failure('PLAYER OFFLINE OR OUT OF RANGE')
    end
    if r.op~='send' then return {ok=false,error='INVALID REQUEST'} end
    if os.epoch('utc')-last<1500 then return {ok=false,error='WAIT BEFORE SENDING'} end
    local allowed; for _,n in ipairs(discoverPlayers()) do if n.id==r.target then allowed=n.selector; break end end
    if not allowed then return {ok=false,error='PLAYER OFFLINE OR OUT OF RANGE'} end
    if type(r.msg)~='string' or #r.msg<1 or #r.msg>240 or type(r.sub)~='string' or #r.sub>120 then return {ok=false,error='INVALID TEXT'} end
    if type(r.color)~='string' or not r.color:match('^#%x%x%x%x%x%x$') then return {ok=false,error='INVALID COLOR'} end
    if r.kind~='chat' and r.kind~='panel' and r.kind~='title' and r.kind~='actionbar' then return {ok=false,error='INVALID TYPE'} end
    local font=({default='minecraft:default',uniform='minecraft:uniform',alt='minecraft:alt'})[r.font] or 'minecraft:default'
    local duration=math.max(3,math.min(30,math.floor(tonumber(r.duration) or 5)))
    local payload=textutils.serializeJSON({text=r.msg,color=r.color,font=font,bold=r.bold==true,italic=r.italic==true,underlined=r.underlined==true})
    local n=allowed; local ok,out
    local prefix='execute as '..n..' at @s run '
    local function send(cmd) return commands.exec(prefix..cmd) end
    last=os.epoch('utc')
    if r.kind=='panel' or r.kind=='chat' then
     ok,out=painterHud(r.target,'vesper_hud_message',{text=r.msg,duration=duration,sender=cfg.owner})
    elseif r.kind=='title' then
     ok,out=send('title @s times 10 '..(duration*20)..' 10')
     if ok then ok,out=send('title @s subtitle '..textutils.serializeJSON({text=r.sub,color='white'})) end
     if ok then ok,out=send('title @s title '..payload) end
    else
     ok,out=send('title @s actionbar '..payload)
     if ok then signalBars[n]={payload=payload,deadline=os.epoch('utc')+duration*1000} end
    end
    if ok and r.sound==true then send('playsound minecraft:block.note_block.pling master @s ~ ~ ~ 1 1') end
    return {ok=ok,error=not ok and ('COMMAND FAILED: '..(type(out)=='table' and table.concat(out,' ') or tostring(out))) or nil}
   end
   local safe,res=pcall(handle); if not safe then res={ok=false,error='SERVER ERROR'} end
   res.seq=r.seq; rednet.send(id,res,'omnis.signal.reply.v1')
  end
 end
end
local function admin()
 local rawPrint=print
 local function print(...) local a={}; for i=1,select('#',...) do a[i]=tostring(select(i,...)):upper() end; rawPrint(table.unpack(a)) end
 local menus={
 MAIN={{'Target management','TARGETS'},{'Radar configuration','RADAR'},{'Tactical deployment','DEPLOY'},{'GPU and diagnostics','GPU'},{'SIGNAL / COMMUNICATION','SIGNAL'},{'VESPER CONTROL','VESPER'}},
 VESPER={{'REGISTER EQUIPPED TECH','TECH_ADD'},{'REMOVE TECH ID','TECH_REMOVE'},{'CONTROL STATUS','CONTROL_STATUS'}},
 SIGNAL={{'COMPOSE MESSAGE','SIGNAL_NEW'},{'REPEAT LAST MESSAGE','SIGNAL_REPEAT'}},
 DEPLOY={{'Teleport to player','TP'},{'Deploy 5 blocks behind','TP5'},{'Deploy 10 blocks behind','TP10'},{'Return to previous position','TPRETURN'},{'Toggle auto spectator','SPECTATOR'},{'Return timer','TIMER'}},
 TARGETS={{'Register nickname','ADD'},{'Remove nickname','REMOVE'},{'Live intelligence','list'},{'Select tracked player','SELECT'},{'Edit SMP alias','ALIAS'}},
 RADAR={{'Range: 256,000 blocks','range 256000'},{'Range: 1,000,000 blocks','range 1000000'}},
 GPU={{'Connection status','gpu-status'},{'Enumerate displays','gpu-list'},{'Reconnect GPU','gpu-retry'},{'Enable GPU','gpu-bind left 0 2624 810'}}
 }
 local section,choice='MAIN',1
 local function paint(x,y,v,fg,bg)
  local w,h=term.getSize(); if y>h or x>w then return end
  term.setCursorPos(x,y); term.setTextColor(fg or colors.white); term.setBackgroundColor(bg or colors.black); term.write(tostring(v):upper():sub(1,w-x+1))
 end
 local function dashboard()
  local w,h=term.getSize(); term.setBackgroundColor(colors.black); term.clear()
  paint(1,1,string.rep(' ',w),colors.white,colors.purple); paint(2,1,'OBLIVIO / OMNIS 4.1.3',colors.white,colors.purple)
  paint(2,2,'STRATEGIC INTELLIGENCE / '..section,colors.lightGray)
  local online=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then online=online+1 end end
  paint(2,4,'GPU '..(gpu and 'ONLINE' or 'OFFLINE'),gpu and colors.lime or colors.purple)
  paint(24,4,'LIVE '..online..'/'..#db.targets,colors.white)
  paint(2,5,db.returnPosition and db.returnPosition.deadline and ('RETURN IN '..math.max(0,math.ceil((db.returnPosition.deadline-os.epoch('utc'))/1000))..'s') or ('RANGE '..db.range..' BLOCKS'),colors.lightGray); paint(2,6,string.rep('-',w-2),colors.gray)
  for i,v in ipairs(menus[section]) do
   local active=i==choice; local bg=active and colors.purple or colors.black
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
 local function pick(items)
  if #items==0 then return nil end
  local n=1
  while true do
   local w,h=term.getSize(); term.setBackgroundColor(colors.black); term.clear()
   paint(2,1,'OBLIVIO / SELECT',colors.white,colors.purple)
   local cap=math.max(1,h-5); local first=math.floor((n-1)/cap)*cap+1
   for j=first,math.min(#items,first+cap-1) do paint(2,3+j-first,(j==n and '> ' or '  ')..items[j],colors.white,j==n and colors.purple or colors.black) end
   paint(2,h-1,'W/S MOVE  ENTER SELECT  Q BACK',colors.lightGray)
   local _,k=os.pullEvent('key')
   if k==keys.w or k==keys.up then n=(n-2)%#items+1 elseif k==keys.s or k==keys.down then n=n%#items+1 elseif k==keys.q then return nil elseif k==keys.enter then return n end
  end
 end
 local function targetPick()
  local names={}; for i,t in ipairs(db.targets) do names[i]=displayName(t)..' / '..t.name end
  local i=pick(names); return i and db.targets[i],i
 end
 local function signal(repeatLast)
  local m
  if repeatLast then m=db.lastSignal; if not m then print('NO SAVED MESSAGE'); return end
  else
   local kinds={'CHAT','TITLE','ACTION BAR'}
   local k=pick(kinds); if not k then return end
   term.clear(); term.setCursorPos(1,2)
   local msg=prompt('MESSAGE:'); if msg=='' then return end
   local sub=k==2 and prompt('SUBTITLE (OPTIONAL):') or ''
   local palette={'white','gray','dark_gray','red','dark_red','gold','yellow','green','dark_green','aqua','dark_aqua','blue','dark_blue','light_purple','dark_purple','black','CUSTOM RGB'}
   local c=pick(palette); if not c then return end
   local color=palette[c]
   if c==#palette then term.clear(); term.setCursorPos(1,2); color=prompt('HEX COLOR (#RRGGBB):'); if not color:match('^#%x%x%x%x%x%x$') then print('INVALID COLOR'); return end end
   local styles={'NORMAL','BOLD','ITALIC','BOLD + ITALIC','UNDERLINED','OBFUSCATED','STRIKETHROUGH'}
   local st=pick(styles); if not st then return end
   local f=pick({'DEFAULT FONT','UNIFORM FONT','GALACTIC FONT'}); if not f then return end
   local duration=5
   if k~=1 then local d=pick({'3 SECONDS','5 SECONDS','10 SECONDS','30 SECONDS'}); if not d then return end; duration=({3,5,10,30})[d] end
   local sounds={'NONE','minecraft:block.note_block.pling','minecraft:block.note_block.bass','minecraft:entity.experience_orb.pickup','minecraft:block.bell.use'}
   local si=pick({'NO SOUND','PING','LOW ALERT','NOTIFICATION','BELL'}); if not si then return end
   m={kind=k,msg=msg,sub=sub,color=color,bold=st==2 or st==4,italic=st==3 or st==4,underlined=st==5,obfuscated=st==6,strikethrough=st==7,font=({'minecraft:default','minecraft:uniform','minecraft:alt'})[f],duration=duration,sound=sounds[si]}
  end
  local dest=pick({'SELECT REGISTERED PLAYER','ALL REGISTERED PLAYERS','TEST ON KORPS23'}); if not dest then return end
  local names={}
  if dest==1 then local t=targetPick(); if not t then return end; names[1]=t.name
  elseif dest==2 then for _,t in ipairs(db.targets) do names[#names+1]=t.name end
  else names[1]='KORPS23' end
  if #names==0 then print('NO RECIPIENTS'); return end
  if pick({'CANCEL','SEND: '..m.msg})~=2 then return end
  local payload=textutils.serializeJSON({text=m.msg,color=m.color,bold=m.bold,italic=m.italic,underlined=m.underlined,obfuscated=m.obfuscated,strikethrough=m.strikethrough,font=m.font})
  local sent=0
  for _,n in ipairs(names) do
   if n:match('^[%w_]+$') and #n<=16 then
    local ok
    if m.kind==1 then ok=commands.exec('tellraw '..n..' '..payload)
    elseif m.kind==2 then
     commands.exec('title '..n..' times 10 '..(m.duration*20)..' 10')
     commands.exec('title '..n..' subtitle '..textutils.serializeJSON({text=m.sub,color='white'}))
     ok=commands.exec('title '..n..' title '..payload)
    else ok=commands.exec('title '..n..' actionbar '..payload) end
    if ok then
     sent=sent+1
     if m.sound~='NONE' then commands.exec('execute at '..n..' run playsound '..m.sound..' master '..n..' ~ ~ ~ 1 1') end
     if m.kind==3 then signalBars[n]={payload=payload,deadline=os.epoch('utc')+m.duration*1000} end
    end
   end
  end
  db.lastSignal=m; save(); term.clear(); term.setCursorPos(1,2); print('SIGNAL SENT: '..sent..' / '..#names)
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
  local line=choose(); term.setBackgroundColor(colors.black); term.clear(); term.setCursorPos(1,1); term.setTextColor(colors.purple); local tw,th=term.getSize()
  paint(1,1,string.rep(' ',tw),colors.white,colors.purple)
  paint(2,1,'OBLIVIO / OPERATIONS',colors.white,colors.purple)
  paint(2,3,section..' / '..menus[section][choice][1],colors.lightGray)
  paint(2,4,string.rep('-',tw-2),colors.gray)
  term.setCursorPos(2,6); term.setBackgroundColor(colors.black); term.setTextColor(colors.white)
  if line=='TECH_ADD' then
   local t=targetPick()
   if t and t.name:match('^[%w_]+$') and #t.name<=16 then
    local labels,ids={},{}
    for _,slot in ipairs(equipment) do
     local id=itemId(t.name,slot[2])
     if id then labels[#labels+1]=slot[1]..': '..id; ids[#ids+1]=id end
    end
    local i=pick(labels)
    if i and pick({'CANCEL','REGISTER '..ids[i]})==2 then
     control.technology[ids[i]]=true; save(); print('TECHNOLOGY REGISTERED')
    elseif #ids==0 then print('NO EQUIPPED ITEMS / OFFLINE') end
   end
   line='noop'
  elseif line=='TECH_REMOVE' then
   local ids={}
   for id,enabled in pairs(control.technology) do if enabled then ids[#ids+1]=id end end
   table.sort(ids)
   local i=pick(ids)
   if i and pick({'CANCEL','REMOVE '..ids[i]})==2 then
    control.technology[ids[i]]=nil; save(); print('TECHNOLOGY REMOVED')
   elseif #ids==0 then print('NO REGISTERED TECH') end
   line='noop'
  elseif line=='CONTROL_STATUS' then
   local locks,fusions,tech=0,0,0
   for _ in pairs(control.locks) do locks=locks+1 end
   for _ in pairs(control.fusion) do fusions=fusions+1 end
   for _ in pairs(control.technology) do tech=tech+1 end
   print('PARALYSIS: '..locks); print('SYMBIOSIS: '..fusions); print('TECH IDS: '..tech)
   if control.lastError then print('LAST CONTROL ERROR: '..control.lastError) end
   line='noop'
  elseif line=='SIGNAL_NEW' or line=='SIGNAL_REPEAT' then signal(line=='SIGNAL_REPEAT'); line='noop'
  elseif line=='TP' or line=='TP5' or line=='TP10' or line=='TPRETURN' then
   local mode=line=='TPRETURN' and 'return' or line=='TP5' and '5' or line=='TP10' and '10' or 'direct'
   local nick=''
   if mode~='return' then
    local t=targetPick(); if t then nick=t.name end
   end
   if (mode=='return' or nick~='') and pick({'Cancel','Confirm deployment'})==2 then if not busy then busy=true; local safe,ok,msg=pcall(deployment,nick,mode); busy=false; print(safe and msg or tostring(ok)) end else print('Cancelled') end
   line='noop'
  elseif line=='TIMER' then
   local durations={15,30,60,120,300,600,900,1800}
   local labels={}; for i,v in ipairs(durations) do labels[i]=v..' seconds' end
   local i=pick(labels); if i then db.deploySeconds=durations[i]; save() end; line='noop'
  elseif line=='SPECTATOR' then db.autoSpectator=db.autoSpectator==false; save(); print('Auto spectator: '..tostring(db.autoSpectator)); line='noop'
  elseif line=='ADD' then local nick=prompt('Minecraft username: '); local alias=prompt('SMP alias (optional): '); line='add '..nick..(alias~='' and ' '..alias or '')
  elseif line=='ALIAS' then local t=targetPick(); line=t and ('alias '..t.name..' '..prompt('New SMP alias: ')) or 'noop'
  elseif line=='REMOVE' then local t=targetPick(); line=t and pick({'Cancel','Confirm removal'})==2 and ('remove '..t.name) or 'noop'
  elseif line=='RANGE' then line='range '..prompt('Range (min 256000): ')
  elseif line=='ORIGIN' then line='origin '..prompt('X Z: ')
  elseif line=='DIM' then line='dim '..prompt('Dimension: ')
  elseif line=='SELECT' then local t,i=targetPick(); if t then selected=i end; line='noop'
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
parallel.waitForAny(poll,render,touch,admin,autosave,deployTimer,signalWorker,pocketServer)
)
  x,y,z=tonumber(x),tonumber(y),tonumber(z)
  if name and x and y and z then
   local pos={x=x,y=y,z=z,dim=dim,time=os.epoch('utc')}
   seen[name]=true
   runtime[name]={online=true,state=state}
   nextRoster[name]={name=name,last=pos,uuid=uuid,member=member=='1'}
  end
 end
 for name,status in pairs(runtime) do if not seen[name] then status.online=false end end
 roster=nextRoster
 radarRevision=radarRevision+1
 return true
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
 local function button(x,y,s,fn) put(x,y,s,colors.white,colors.purple); hits[#hits+1]={x=x,y=y,n=#s,fn=fn} end
 put(2,1,'OBLIVIO // OMNIS',colors.purple); put(2,2,'STRATEGIC INTELLIGENCE / LIVE',colors.lightGray)
 for j=1,4 do for i=0,95 do local a=i*math.pi/48; put(cx+math.cos(a)*rx*j/4,cy+math.sin(a)*ry*j/4,'.',colors.gray) end end
 for i=-rx,rx do put(cx+i,cy,'-',colors.gray) end; for i=-ry,ry do put(cx,cy+i,'|',colors.gray) end
 for j=1,ry*2 do local a=phase; put(cx+math.cos(a)*rx*j/(ry*2),cy+math.sin(a)*ry*j/(ry*2),'.',colors.purple) end
 put(cx,cy,'+',colors.white); put(cx,cy-ry-1,'N',colors.lightGray); put(cx,cy+ry+1,'S',colors.lightGray)
 for i,t in ipairs(db.targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online and p.dim==(db.dimension or 'minecraft:overworld') then local dx,dz=(p.x-db.origin.x)/range,(p.z-db.origin.z)/range; local d=math.sqrt(dx*dx+dz*dz); if d>1 then dx,dz=dx/d,dz/d end; put(cx+dx*rx,cy+dz*ry,i==selected and 'X' or '*',d>1 and colors.orange or colors.purple) end end
 local sx=split+2; put(sx,3,'REGISTERED TARGETS',colors.purple); local rows=math.max(1,h-16); local first=(page-1)*rows+1
 for j=0,rows-1 do local i=first+j; local t=db.targets[i]; if t then local r=runtime[t.name]; local y=5+j; put(sx,y,(i==selected and '> ' or '  ')..t.name, r and r.online and colors.white or colors.gray); hits[#hits+1]={x=sx,y=y,n=w-sx+1,fn=function() selected=i end} end end
 local y=h-10; local t=db.targets[selected]; if t then local p=t.last; local r=runtime[t.name]; put(sx,y,t.name,colors.purple); put(sx,y+1,r and r.online and 'TRACKING' or 'NO SIGNAL',r and r.online and colors.lime or colors.orange); if p then put(sx,y+2,('X %.1f'):format(p.x)); put(sx,y+3,('Y %.1f'):format(p.y)); put(sx,y+4,('Z %.1f'):format(p.z)); put(sx,y+5,p.dim,colors.lightGray); put(sx,y+6,('SPEED %.1f b/s'):format(r and r.online and r.speed or 0)); end end
 button(2,h-1,' ZOOM + ',function() db.range=math.max(256000,db.range/2); save() end); button(12,h-1,' ZOOM - ',function() db.range=math.min(33554432,db.range*2); save() end); button(sx,h-2,' PREV ',function() page=math.max(1,page-1) end); button(sx+8,h-2,' NEXT ',function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end); put(23,h-1,'RANGE '..range..'b',colors.lightGray)
end
local logo={{19,0,3},{20,1,2},{19,2,3},{18,3,4},{17,4,8},{16,5,9},{15,6,11},{14,7,8},{24,7,2},{14,8,8},{23,8,5},{13,9,9},{23,9,6},{13,10,9},{23,10,6},{13,11,9},{24,11,5},{13,12,4},{18,12,4},{25,12,4},{13,13,4},{18,13,4},{25,13,4},{13,14,4},{18,14,4},{25,14,4},{13,15,4},{18,15,4},{25,15,4},{8,16,3},{13,16,4},{18,16,4},{25,16,4},{31,16,3},{8,17,3},{13,17,4},{18,17,4},{25,17,4},{31,17,3},{7,18,4},{13,18,4},{18,18,4},{25,18,4},{31,18,4},{6,19,5},{13,19,4},{18,19,4},{25,19,4},{31,19,5},{5,20,6},{13,20,4},{18,20,4},{25,20,4},{31,20,6},{4,21,7},{13,21,4},{20,21,2},{25,21,4},{31,21,7},{133,21,3},{141,21,3},{4,22,7},{13,22,4},{20,22,2},{25,22,4},{31,22,7},{133,22,4},{140,22,4},{4,23,7},{13,23,4},{20,23,2},{25,23,4},{31,23,7},{133,23,4},{140,23,4},{4,24,7},{13,24,4},{19,24,3},{25,24,4},{31,24,7},{133,24,4},{140,24,3},{3,25,8},{13,25,4},{19,25,4},{25,25,4},{31,25,7},{134,25,3},{139,25,3},{2,26,6},{9,26,1},{13,26,16},{31,26,2},{34,26,4},{135,26,2},{139,26,3},{3,27,5},{13,27,16},{34,27,4},{57,27,4},{135,27,7},{4,28,4},{13,28,16},{34,28,4},{55,28,9},{70,28,9},{83,28,6},{96,28,12},{116,28,11},{134,28,9},{3,29,5},{12,29,18},{34,29,4},{52,29,15},{70,29,10},{84,29,6},{96,29,12},{116,29,12},{132,29,13},{3,30,5},{11,30,6},{19,30,3},{23,30,8},{34,30,4},{51,30,6},{62,30,5},{70,30,5},{76,30,5},{85,30,3},{98,30,3},{103,30,6},{116,30,4},{123,30,4},{131,30,6},{138,30,8},{3,31,5},{9,31,8},{20,31,2},{24,31,8},{34,31,4},{51,31,5},{63,31,5},{71,31,4},{76,31,5},{85,31,3},{98,31,3},{104,31,5},{116,31,4},{123,31,4},{130,31,7},{138,31,9},{2,32,6},{9,32,8},{20,32,2},{25,32,8},{34,32,4},{51,32,4},{64,32,5},{71,32,4},{77,32,4},{85,32,3},{98,32,3},{104,32,5},{116,32,3},{123,32,4},{129,32,4},{135,32,2},{138,32,10},{3,33,5},{9,33,8},{20,33,2},{25,33,8},{34,33,4},{50,33,4},{65,33,4},{71,33,4},{77,33,4},{85,33,3},{98,33,3},{104,33,5},{116,33,3},{123,33,4},{129,33,4},{135,33,2},{138,33,5},{144,33,4},{4,34,13},{20,34,2},{25,34,13},{50,34,4},{65,34,4},{71,34,4},{77,34,4},{85,34,3},{98,34,3},{106,34,4},{115,34,4},{123,34,4},{128,34,4},{135,34,2},{138,34,5},{145,34,4},{3,35,14},{20,35,2},{25,35,13},{50,35,3},{65,35,4},{71,35,4},{76,35,5},{85,35,3},{98,35,3},{106,35,4},{115,35,3},{123,35,4},{128,35,4},{135,35,2},{139,35,4},{145,35,4},{3,36,14},{20,36,2},{25,36,13},{50,36,2},{65,36,4},{71,36,4},{76,36,5},{85,36,3},{98,36,3},{106,36,5},{114,36,4},{123,36,4},{128,36,4},{135,36,2},{139,36,4},{145,36,4},{3,37,9},{13,37,4},{20,37,2},{25,37,13},{50,37,2},{65,37,4},{71,37,10},{85,37,3},{98,37,3},{106,37,5},{114,37,4},{123,37,4},{128,37,4},{135,37,2},{139,37,4},{145,37,4},{3,38,9},{13,38,4},{20,38,2},{25,38,13},{50,38,2},{65,38,4},{71,38,4},{77,38,5},{85,38,3},{98,38,3},{107,38,4},{114,38,2},{123,38,4},{128,38,4},{135,38,2},{138,38,5},{145,38,4},{2,39,10},{13,39,4},{18,39,4},{25,39,13},{50,39,3},{65,39,4},{71,39,4},{78,39,4},{85,39,3},{98,39,3},{107,39,4},{113,39,3},{123,39,4},{128,39,4},{135,39,2},{138,39,5},{145,39,4},{2,40,10},{13,40,4},{18,40,4},{25,40,14},{50,40,4},{65,40,4},{71,40,4},{79,40,3},{85,40,3},{98,40,3},{108,40,8},{123,40,4},{128,40,4},{135,40,2},{138,40,5},{145,40,4},{1,41,11},{13,41,4},{18,41,4},{25,41,16},{50,41,4},{65,41,4},{71,41,4},{80,41,2},{85,41,3},{98,41,3},{108,41,7},{123,41,4},{129,41,3},{135,41,2},{139,41,4},{144,41,4},{0,42,12},{13,42,4},{18,42,4},{25,42,16},{50,42,4},{64,42,4},{71,42,4},{80,42,2},{85,42,3},{98,42,3},{108,42,7},{123,42,4},{129,42,4},{135,42,2},{139,42,4},{144,42,4},{0,43,5},{8,43,9},{18,43,4},{25,43,9},{36,43,5},{51,43,4},{64,43,4},{71,43,4},{79,43,3},{85,43,3},{94,43,1},{98,43,3},{110,43,5},{123,43,4},{129,43,8},{139,43,9},{0,44,5},{8,44,9},{18,44,4},{25,44,9},{36,44,5},{51,44,4},{56,44,1},{62,44,6},{71,44,4},{78,44,4},{85,44,3},{92,44,3},{98,44,3},{110,44,4},{123,44,4},{130,44,7},{139,44,8},{0,45,6},{8,45,9},{18,45,4},{25,45,8},{36,45,5},{51,45,7},{61,45,6},{70,45,5},{77,45,6},{85,45,3},{91,45,5},{98,45,3},{110,45,4},{123,45,4},{131,45,6},{138,45,8},{1,46,7},{9,46,8},{18,46,4},{25,46,8},{34,46,7},{53,46,13},{69,46,12},{82,46,14},{97,46,5},{110,46,4},{122,46,6},{132,46,13},{1,47,7},{9,47,8},{18,47,4},{25,47,7},{34,47,7},{55,47,8},{70,47,3},{74,47,3},{82,47,12},{97,47,3},{111,47,2},{121,47,7},{135,47,8},{2,48,6},{10,48,21},{34,48,6},{55,48,7},{71,48,2},{75,48,2},{83,48,11},{97,48,2},{111,48,1},{122,48,6},{135,48,8},{2,49,6},{10,49,20},{34,49,6},{135,49,8},{1,50,7},{12,50,17},{34,50,7},{135,50,8},{1,51,7},{13,51,16},{33,51,8},{135,51,8},{2,52,7},{13,52,4},{18,52,6},{25,52,4},{33,52,7},{134,52,2},{139,52,3},{3,53,7},{13,53,4},{18,53,5},{25,53,4},{32,53,7},{135,53,1},{140,53,2},{5,54,6},{13,54,4},{18,54,4},{25,54,4},{31,54,6},{8,55,3},{12,55,5},{18,55,4},{25,55,4},{31,55,3},{10,56,7},{18,56,4},{25,56,5},{11,57,6},{18,57,4},{25,57,5},{12,58,5},{18,58,4},{25,58,5},{14,59,8},{24,59,3},{15,60,7},{23,60,4},{16,61,6},{24,61,2},{18,62,4},{18,63,4},{18,64,4},{18,65,3},{18,66,3},{18,67,3}}
local logoW,logoH=149,68
local busy=false
local function deployment(nick,mode)
 if mode=='return' then
  local p=db.returnPosition
  if not p then return false,'No return position' end
  local ok,out=commands.exec(('execute in %s run tp KORPS23 %.4f %.4f %.4f'):format(p.dim,p.x,p.y,p.z))
  if not ok then return false,table.concat(out or {},' ') end
  if p.mode then commands.exec('gamemode '..p.mode..' KORPS23') end
  db.returnPosition=nil; save(); return true,'Returned'
 end
 local found
 for _,t in ipairs(db.targets) do if t.name:lower()==nick:lower() then found=t; break end end
 if not found or not found.name:match('^[%w_]+$') then return false,'Invalid target' end
 local pos=query('KORPS23','Pos'); local dim=query('KORPS23','Dimension')
 local x,y,z
 if pos then x,y,z=pos:match('%[([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?,%s*([%+%-%.%deE]+)[dD]?%]') end
 dim=dim and dim:match('([%w_.-]+:[%w_./-]+)')
 if not tonumber(x) or not tonumber(y) or not tonumber(z) or not dim then return false,'Cannot save operator position' end
 local previous
 for _,m in ipairs({'survival','creative','adventure','spectator'}) do
  if commands.exec('execute if entity @a[name=KORPS23,gamemode='..m..']') then previous=m; break end
 end
 local command='tp KORPS23 '..found.name
 if mode=='5' or mode=='10' then command='execute at '..found.name..' rotated ~ 0 positioned ^ ^ ^-'..mode..' if block ~ ~ ~ minecraft:air if block ~ ~1 ~ minecraft:air unless block ~ ~-1 ~ minecraft:air run tp KORPS23 ~ ~ ~' end
 local ok,out=commands.exec(command)
 if not ok then return false,'Teleport failed: '..table.concat(out or {},' ') end
 local p=db.returnPosition or {x=tonumber(x),y=tonumber(y),z=tonumber(z),dim=dim,mode=previous}
 p.deadline=os.epoch('utc')+(db.deploySeconds or 60)*1000
 db.returnPosition=p; save()
 if db.autoSpectator~=false and previous and previous~='spectator' then
  local spec=commands.exec('gamemode spectator KORPS23')
  if not spec then return true,'Teleported; spectator failed; return scheduled' end
 end
 return true,'Deployment complete'
end
local function deployTimer()
 while true do
  local p=db.returnPosition
  if not busy and p and p.deadline and os.epoch('utc')>=p.deadline then
   busy=true; local ok=pcall(deployment,'','return'); busy=false
  end
  sleep(1)
 end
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
 gpu.clear(id,8,9,12); rect(0,0,W,100*scale,24,12,18); rect(0,98*scale,W,2,230,45,65); brand(24,8*scale,math.min(1.25*scale,80*scale/logoH)); txt(W*.22,18*scale,'OMNIS / SURVEILLANCE',38,240,65,80); txt(W*.22,62*scale,'OBLIVIO // STRATEGIC INTELLIGENCE / V3.7.1',19,160,145,155)
 local count=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then count=count+1 end end
 txt(W*.78,32*scale,'ONLINE '..count..' / '..#db.targets,26,90,220,155)
 local top=115*scale; local bottom=H-80*scale; local split=W*.61; local cx=split*.5; local cy=(top+bottom)/2; local rad=math.min(split*.42/2.02,(bottom-top)*.43); local aspect=2.02
 rect(12,top,split-24,bottom-top,14,12,18); rect(split,top,W-split-12,bottom-top,19,15,22); rect(12,top,split-24,3,125,35,48); rect(split,top,W-split-12,3,125,35,48); rect(split,top,3,bottom-top,80,30,40)
 local target=db.targets[selected]; local origin=db.origin; local dimension=db.dimension or 'minecraft:overworld'; if follow and target and target.last then origin=target.last; dimension=origin.dim end
 if true then
 for j=1,4 do for i=0,159 do local a=i*math.pi/80; local b=a+math.pi/80; line(cx+math.cos(a)*rad*aspect*j/4,cy+math.sin(a)*rad*j/4,cx+math.cos(b)*rad*aspect*j/4,cy+math.sin(b)*rad*j/4,85,36,48) end end
 for j=0,7 do local a=j*math.pi/4; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,54,29,39) end
 for j=0,9 do local a=phase-j*.035; line(cx,cy,cx+math.cos(a)*rad*aspect,cy+math.sin(a)*rad,math.floor(220-j*17),35,52) end
 txt(cx-8,cy-rad-30*scale,'N',22); txt(cx-8,cy+rad+8,'S',22); txt(cx-rad*aspect-30,cy,'W',22); txt(cx+rad*aspect+12,cy,'E',22)
 local function project(p) local x,z=(p.x-origin.x)/db.range,(p.z-origin.z)/db.range; local d=math.sqrt(x*x+z*z); if d>1 then x,z=x/d,z/d end; return cx+x*rad*aspect,cy+z*rad,d end
 for i,t in ipairs(db.targets) do local p=t.last; local r=runtime[t.name]; if p and r and r.online and p.dim==dimension then local tr=trails[t.name] or {}; local ax,ay; for _,v in ipairs(tr) do if v.dim==dimension then local x,y=project(v); if ax then line(ax,ay,x,y,95,35,48) end; ax,ay=x,y end end; local x,y,d=project(p); rect(x-5,y-5,10,10,245,65,d>1 and 20 or 85); if i==selected then rect(x-12,y-12,24,2,255,180,185); rect(x-12,y+12,24,2,255,180,185) end; txt(math.min(x+14,split-220),y-20,displayName(t),20,245,150,155) end end
 local other=0
 for _,t in ipairs(db.targets) do local p=t.last; local rr=runtime[t.name]; if p and rr and rr.online and p.dim~=dimension then other=other+1; if other<=12 then txt(28,top+45*scale+other*25*scale,displayName(t)..' / '..p.dim,17,190,150,170) end end end
 txt(28,top+12,'LIVE RADAR / '..dimension,22,180,100,115); txt(28,bottom-35*scale,'RANGE '..db.range..' BLOCKS',20)
 else txt(28,top+15,'SIGNAL ARCHIVES',32,240,65,80); for i=1,math.min(#events,12) do local e=events[#events-i+1]; txt(32,top+(40+i*38)*scale,e.name..' / '..e.status,24) end end
 local sx=split+24; txt(sx,top+12,'REGISTERED TARGETS / LIVE XYZ',27,240,65,80)
 local rows=math.max(1,math.floor((bottom-top-55*scale)/(76*scale)))
 page=math.min(page,math.max(1,math.ceil(#db.targets/rows)))
 for j=1,rows do
  local i=(page-1)*rows+j; local t=db.targets[i]
  if t then
   local y=top+(50+(j-1)*76)*scale; local rr=runtime[t.name]; local online=rr and rr.online
   rect(sx,y,W-sx-30,70*scale,30,20,30)
   txt(sx+10,y+3,displayName(t),25)
   txt(W-230*scale,y+3,online and 'LIVE' or 'OFFLINE',20,online and 80 or 180,online and 220 or 110,120)
   if t.last then
    txt(sx+10,y+27*scale,('X %.0f  Y %.0f  Z %.0f'):format(t.last.x,t.last.y,t.last.z),23)
    txt(sx+10,y+49*scale,t.last.dim..(online and '' or ' / LAST KNOWN'),17,155,145,155)
   end
   hit(sx,y,W-sx-30,70*scale,function() selected=i end)
  end
 end
 local bw=W/5
 local labels={'ZOOM +','ZOOM -','FOLLOW OFF','PREV','NEXT'}
 local actions={function() db.range=math.max(256000,db.range/2); save() end,function() db.range=math.min(33554432,db.range*2); save() end,function() follow=false; tab='RADAR' end,function() page=math.max(1,page-1) end,function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end}
 for i=1,5 do btn((i-1)*bw+5,H-65*scale,bw-10,55*scale,labels[i],actions[i]) end
 gpu.updateDisplay(id)
end

local function render() sleep(3); local retry=0; while true do if not gpu and db.gpu and os.clock()>=retry then retry=os.clock()+5; bind() end; phase=(phase+0.12)%(2*math.pi); if gpu then mon=virtual; local ok,e=pcall(function() native() end); if not ok then gpuError=tostring(e); gpu=nil; hits={}; -- GPU error retained for diagnostics
 end else physical.setBackgroundColor(colors.black); physical.clear(); physical.setCursorPos(1,1); physical.setTextColor(colors.purple); physical.write('DIRECTGPU OFFLINE - see gpu-status'); hits={} end; sleep(0.25) end end
local function touch() while true do local _,side,x,y=os.pullEvent('monitor_touch'); if side==peripheral.getName(physical) then for _,b in ipairs(hits) do if y>=b.y and y<b.y+(b.hh or 1) and x>=b.x and x<b.x+b.n then b.fn(); break end end end end end
local signalBars={}
local function signalWorker()
 while true do
  for n,m in pairs(signalBars) do
   if os.epoch('utc')>=m.deadline then signalBars[n]=nil
   else commands.exec('title '..n..' actionbar '..m.payload) end
  end
  sleep(1)
 end
end
-- VESPER member-control state lives on OMNIS, never in the pocket.
db.vesper=type(db.vesper)=='table' and db.vesper or {}
local control=db.vesper
for _,key in ipairs({'locks','fusion','technology'}) do
 if type(control[key])~='table' then control[key]={} end
end
local PARALYSIS='synthmod:paralisia'
local BLEEDING='legendary_monsters:bleeding'
local SYMBIOSIS_HEALTH_RESERVE=4
local SYMBIOSIS_LORE={
 'Isto é tecnologia Oblivio.',
 'Impossível destruir. Impossível remover.',
 'Você será eternamente leal à Oblivio e ao ZERO.'
}
local function uuidSelector(uuid,extra)
 if type(uuid)~='string' or not uuid:match('^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$') then return nil end
 local raw=uuid:gsub('-','')
 local parts={}
 for i=1,32,8 do
  local v=tonumber(raw:sub(i,i+7),16)
  parts[#parts+1]=string.format('%.0f',v>=2147483648 and v-4294967296 or v)
 end
 return '@a[nbt={UUID:[I;'..table.concat(parts,',')..']},limit=1'..(extra or '')..']'
end
local function memberExec(uuid,cmd,damageable)
 local selector=uuidSelector(uuid,damageable and ',gamemode=!creative,gamemode=!spectator' or nil)
 if not selector then return false,{} end
 return commands.exec('execute as '..selector..' at @s run '..cmd)
end
local function isOnline(uuid,damageable)
 local selector=uuidSelector(uuid,damageable and ',gamemode=!creative,gamemode=!spectator' or nil)
 return selector and commands.exec('execute if entity '..selector) or false
end
local function numberData(uuid,key)
 local ok,out=memberExec(uuid,'data get entity @s '..key)
 if not ok then return nil end
 for _,ln in ipairs(out or {}) do
  local v=tonumber(ln:match(':%s*([%+%-%.%deE]+)[fFdDbBsSlL]?%s*$'))
  if v and v==v and math.abs(v)<100000000 then return v end
 end
end
local function validItemId(id)
 return type(id)=='string' and #id<=160 and id:match('^[a-z0-9_.%-]+:[a-z0-9_./%-]+$')~=nil
end
local equipment={
 {'HELMET','Inventory[{Slot:103b}]','armor.head'},
 {'CHESTPLATE','Inventory[{Slot:102b}]','armor.chest'},
 {'LEGGINGS','Inventory[{Slot:101b}]','armor.legs'},
 {'BOOTS','Inventory[{Slot:100b}]','armor.feet'},
 {'MAIN HAND','SelectedItem'},
 {'OFF HAND','Inventory[{Slot:-106b}]'}
}
local function itemId(selector,path)
 local ok,out=commands.exec('data get entity '..selector..' '..path..'.id')
 if not ok then return nil end
 for _,ln in ipairs(out or {}) do
  local id=ln:match("[\"']([a-z0-9_.%-]+:[a-z0-9_./%-]+)[\"']%s*$") or ln:match('([a-z0-9_.%-]+:[a-z0-9_./%-]+)%s*$')
  if validItemId(id) and id~='minecraft:air' then return id end
 end
end
local zoeArmor={}
local zoeBySlot={['armor.head']={},['armor.chest']={},['armor.legs']={},['armor.feet']={}}
for _,set in ipairs({'aristocrat','diaspora','insomnia','marshdart','scorpion','sentress','tyrant'}) do
 for slot,part in pairs({['armor.head']='helmet',['armor.chest']='chestplate',['armor.legs']='leggings',['armor.feet']='boots'}) do
  local id='zoe:'..set..'_'..part
  zoeArmor[id]=true
  local ids=zoeBySlot[slot]
  ids[#ids+1]=id
 end
end
for _,color in ipairs({'blue','flame','green','pink','red','sun'}) do
 local id='zoe:'..color..'light_helmet'
 zoeArmor[id]=true
 local ids=zoeBySlot['armor.head']
 ids[#ids+1]=id
end
local function equippedPath(slot,id)
 return slot[2]:sub(1,-3)..',id:"'..id..'"}]'
end
local function technologyArmor(uuid)
 local pieces={}
 local selector=uuidSelector(uuid)
 if not selector then return pieces end
 for _,slot in ipairs(equipment) do
  if slot[3] then
   local item=itemId(selector,slot[2])
   if item and (zoeArmor[item] or control.technology[item]==true or
      commands.exec('execute if data entity '..selector..' '..slot[2]..'.tag{oblivio_technology:1b}')) then
    pieces[slot[3]]=item
   else
    -- Match the registered item ID in the slot directly, without parsing chat feedback.
    for _,id in ipairs(zoeBySlot[slot[3]]) do
     if commands.exec('execute if data entity '..selector..' '..equippedPath(slot,id)) then
      pieces[slot[3]]=id
      break
     end
    end
   end
  end
 end
 return pieces
end
local function armorStillEquipped(uuid,original)
 if type(original)~='table' or not next(original) then return false end
 for _,slot in ipairs(equipment) do
  local id=slot[3] and original[slot[3]]
  if id and (not validItemId(id) or not memberExec(uuid,'execute if data entity @s '..equippedPath(slot,id))) then
   return false
  end
 end
 return true
end
local function bindArmor(uuid,pieces)
 local bound,failed=0,0
 local tag='omnis_binding_'..uuid:gsub('-','')
 -- Stage vertically away from the wearer while keeping the stand in the same chunk.
 local stand='@e[type=minecraft:armor_stand,tag='..tag..',distance=..80,limit=1,sort=nearest]'
 local equipSounds={
  aristocrat='block.wool.place',
  diaspora='item.armor.equip_chain',
  insomnia='item.armor.equip_leather',
  marshdart='item.armor.equip_chain',
  scorpion='item.armor.equip_elytra',
  sentress='item.armor.equip_chain',
  tyrant='item.armor.equip_netherite'
 }
 local function cleanStand()
  memberExec(uuid,'item replace entity '..stand..' weapon.mainhand with minecraft:air')
  -- Only remove an empty stand so a staged copy cannot drop on the ground.
  memberExec(uuid,'execute as '..stand..
   ' unless data entity @s HandItems[0].id unless data entity @s HandItems[1].id run kill @s')
 end
 cleanStand()
 local ready=memberExec(uuid,'summon minecraft:armor_stand ~ ~-64 ~ {Tags:["'..tag..
  '"],Invisible:1b,Invulnerable:1b,Marker:1b,NoGravity:1b,Silent:1b}',true)
 local item='HandItems[0]'
 local enchant='{id:"minecraft:binding_curse",lvl:1s}'
 for _,slot in ipairs(equipment) do
  local id=slot[3] and pieces[slot[3]]
  if validItemId(id) then
   local itemPath=equippedPath(slot,id)
   local copied=ready and memberExec(uuid,'execute if data entity @s '..itemPath..
    ' run item replace entity '..stand..' weapon.mainhand from entity @s '..slot[3],true)
   local ok=false
   if copied then
    local modify='data modify entity '..stand..' '..item..'.tag'
    local name="'"..textutils.serializeJSON({text='Tecnologia Oblivio',color='red',italic=true}).."'"
    memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag run '..modify..' set value {}')
    memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag.display run '..modify..'.display set value {}')
    memberExec(uuid,modify..'.display.Name set value '..name)
    local lorePath=item..'.tag.display.Lore'
    memberExec(uuid,'execute unless data entity '..stand..' '..lorePath..' run '..modify..'.display.Lore set value []')
    for _,line in ipairs(SYMBIOSIS_LORE) do
     local lore="'"..textutils.serializeJSON({text=line,color='red',italic=true}).."'"
     memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag.display{Lore:['..lore..
      ']} run '..modify..'.display.Lore append value '..lore)
    end
    memberExec(uuid,'execute unless data entity '..stand..' '..item..'.tag.Enchantments run '..modify..'.Enchantments set value []')
    memberExec(uuid,'execute unless data entity '..stand..' '..item..
     '.tag.Enchantments[{id:"minecraft:binding_curse"}] run '..modify..'.Enchantments append value '..enchant)
    memberExec(uuid,modify..'.oblivio_symbiosis set value 1b')
    memberExec(uuid,modify..'.Unbreakable set value 1b')
    ok=memberExec(uuid,'execute if data entity @s '..itemPath..' if data entity '..stand..' '..item..
     '.tag{oblivio_symbiosis:1b,Unbreakable:1b,display:{Name:'..name..'},Enchantments:[{id:"minecraft:binding_curse"}]} run item replace entity @s '..
     slot[3]..' from entity '..stand..' weapon.mainhand',true)
   end
   if ok then
    bound=bound+1
    local sound=equipSounds[id:match('^zoe:([a-z]+)_') or ''] or 'item.armor.equip_generic'
    memberExec(uuid,'stopsound @a[distance=..16] player minecraft:'..sound)
   else failed=failed+1 end
  end
 end
 if ready then cleanStand() end
 if bound>0 then
  memberExec(uuid,'playsound mekanism:tile.machine.precision_sawmill player @a[distance=..16] ~ ~ ~ 2.5 0.55')
 end
 return bound,failed
end
local function alert(uuid,title,subtitle,color,seconds)
 memberExec(uuid,'title @s times 5 '..(seconds*20)..' 5')
 memberExec(uuid,'title @s subtitle '..textutils.serializeJSON({text=subtitle,color='white'}))
 memberExec(uuid,'title @s title '..textutils.serializeJSON({text=title,color=color,bold=true}))
end
local function actionBar(uuid,msg,color)
 memberExec(uuid,'title @s actionbar '..textutils.serializeJSON({text=msg,color=color,bold=true}))
end
local function dispatchStored(uuid,channel,payload)
 if not uuidSelector(uuid) then return false,{'INVALID HUD TARGET'} end
 local key='p'..uuid:gsub('-','')
 local storage='storage oblivio:'..channel..' '..key
 local json=textutils.serializeJSON(payload)
 local literal="'"..json:gsub("\\","\\\\"):gsub("'","\\'").."'"
 if commands.exec('data modify '..storage..' set value '..literal) then
  memberExec(uuid,'kubejs custom_command '..channel)
  -- The KubeJS handler consumes this entry only after issuing the Painter update.
  if commands.exec('execute unless data '..storage) then return true,{} end
  if channel=='vesper_puppet' then
   local _,lines=commands.exec('data get '..storage)
   commands.exec('data remove '..storage)
   for _,line in ipairs(lines or {}) do
    local code=line:match('PUPPET_ERROR_([A-Z_]+)')
    if code then return false,{code:gsub('_',' ')} end
   end
   return false,{'PUPPET SCRIPT DID NOT RESPOND'}
  end
 end
 commands.exec('data remove '..storage)
 return false,{'SERVER SCRIPT DID NOT ACCEPT REQUEST'}
end
local function painterHud(uuid,command,payload)
 local ok,out=dispatchStored(uuid,'vesper_hud',payload)
 if ok then return ok,out end
 return memberExec(uuid,command..' '..textutils.serializeJSON(payload))
end
local function procedureHud(uuid,mode,remaining)
 return painterHud(uuid,'vesper_hud_status',{mode=mode,remaining=remaining})
end
local function failure(err) return {ok=false,error=err} end
local function result(msg) return {ok=true,message=msg} end
local function controlStatus(uuid)
 local lock=control.locks[uuid]
 if lock then
  if lock.release then return 'RELEASE PENDING' end
  return lock.deadline and 'INCAPACITATED' or 'PARALYZED'
 end
 if control.fusion[uuid] then
  return control.fusion[uuid].finished and 'CLEANUP PENDING' or 'SYMBIOSIS'
 end
 return 'AVAILABLE'
end
local function listLocks()
 local names={}
 for uuid,lock in pairs(control.locks) do
  if uuidSelector(uuid) and type(lock)=='table' then
   names[#names+1]={id=uuid,label=lock.label or uuid,status=controlStatus(uuid)}
  end
 end
 table.sort(names,function(a,b) return tostring(a.label)<tostring(b.label) end)
 return names
end
local function releaseLock(uuid)
 local lock=control.locks[uuid]
 if not lock then return failure('NO ACTIVE PARALYSIS') end
 lock.release=true; save()
 if isOnline(uuid) then
  -- An absent effect also causes /effect clear to report false; no reapply after release.
  memberExec(uuid,'effect clear @s '..PARALYSIS)
  control.locks[uuid]=nil; save()
  if not procedureHud(uuid,'release') then actionBar(uuid,'VESPER / RESTRICAO LIBERADA','light_purple') end
  return result('MEMBER RELEASED')
 end
 return result('RELEASE QUEUED / OFFLINE')
end
local function fusionFinish(uuid,state,completed)
 state.finished=true; state.completed=false
 if isOnline(uuid) then
  if completed then
   local bound,failed=bindArmor(uuid,state.armor)
   if bound>0 and failed==0 then
    if not procedureHud(uuid,'complete') then
     alert(uuid,'SIMBIOSE COMPLETA','Ligamento aplicado a '..bound..' peca(s).','#D28AFF',3)
    end
   else
    control.lastError=('SYMBIOSIS ARMOR / %d APPLIED / %d FAILED'):format(bound,failed)
    if not procedureHud(uuid,'partial') then
     actionBar(uuid,('VESPER / LIGAMENTO %d APLICADO, %d FALHOU'):format(bound,failed),'yellow')
    end
   end
  elseif not procedureHud(uuid,'interrupt') then
   actionBar(uuid,'VESPER / SIMBIOSE INTERROMPIDA','yellow')
  end
  control.fusion[uuid]=nil
 end
 save()
end
local function serviceControl()
 local now=os.epoch('utc')
 for uuid,l in pairs(control.locks) do
  if uuidSelector(uuid) and type(l)=='table' then
   if l.release then
    if isOnline(uuid) then releaseLock(uuid) end
   elseif l.deadline then
    if now>=l.deadline then releaseLock(uuid) end
   elseif isOnline(uuid) then
    -- Infinite duration survives a central outage; this restores removal by milk or respawn.
    memberExec(uuid,'effect give @s '..PARALYSIS..' infinite 0 true')
    procedureHud(uuid,'lock')
   end
  end
 end
 for uuid,s in pairs(control.fusion) do
  if uuidSelector(uuid) and type(s)=='table' and type(s.deadline)=='number' then
   if s.finished then
    if isOnline(uuid) then fusionFinish(uuid,s,false) end
   elseif not isOnline(uuid,true) or not armorStillEquipped(uuid,s.armor) then fusionFinish(uuid,s,false)
   else
    local hp=numberData(uuid,'Health')
    if not hp or hp<=0 then
     fusionFinish(uuid,s,false)
    elseif now>=s.deadline then
     fusionFinish(uuid,s,true)
    else
     if now>=(s.nextPulse or 0) then
      s.nextPulse=now+1000
      -- A 20-tick pulse shows the effect without reaching its 30-tick damage interval.
      memberExec(uuid,'effect give @s '..BLEEDING..' 1 0 false',true)
      if hp>=SYMBIOSIS_HEALTH_RESERVE+1 then memberExec(uuid,'damage @s 1 minecraft:magic',true) end
     end
     local remaining=math.max(0,math.ceil((s.deadline-os.epoch('utc'))/1000))
     if not procedureHud(uuid,'fusion',remaining) then
      actionBar(uuid,('VESPER / SIMBIOSE %02ds'):format(remaining),'light_purple')
     end
    end
   end
  end
 end
end
local function executeControl(op,member)
 local uuid=member.id
 if op=='release' then return releaseLock(uuid) end
 if commands.exec('execute if entity '..uuidSelector(uuid,',tag=vesper_puppet_active')) then
  return failure('STOP PUPPET FIRST')
 end
 if op=='paralyze' then
  if control.locks[uuid] and not control.locks[uuid].release then return failure('MEMBER ALREADY PARALYZED') end
  if control.fusion[uuid] then return failure('SYMBIOSIS ACTIVE') end
  local previous=control.locks[uuid]
  control.locks[uuid]={label=member.label}; save()
  local ok=memberExec(uuid,'effect give @s '..PARALYSIS..' infinite 0 true')
  if not ok then control.locks[uuid]=previous; save(); return failure('PARALYSIS EFFECT FAILED') end
  if not procedureHud(uuid,'lock') then actionBar(uuid,'VESPER / CONTROLE MOTOR SUSPENSO','dark_purple') end
  return result('PARALYSIS ACTIVE')
 elseif op=='symbiosis' then
  if control.fusion[uuid] then return failure('SYMBIOSIS ALREADY ACTIVE') end
  if control.locks[uuid] then return failure('RELEASE MEMBER FIRST') end
  if not isOnline(uuid,true) then return failure('SURVIVAL / ADVENTURE ONLY') end
  local armor=technologyArmor(uuid)
  if not next(armor) then return failure('NO OBLIVIO ARMOR EQUIPPED') end
  local hp=numberData(uuid,'Health')
  if not hp or hp<=8 then return failure('HEALTH TOO LOW') end
  local started=os.epoch('utc')
  control.fusion[uuid]={label=member.label,deadline=started+15000,nextPulse=started+1000,armor=armor}; save()
  memberExec(uuid,'effect give @s '..BLEEDING..' 1 0 false',true)
  memberExec(uuid,'damage @s 1 minecraft:magic',true)
  if not procedureHud(uuid,'fusion',15) then
   alert(uuid,'SIMBIOSE INICIADA','A tecnologia esta se fundindo a sua pele e ossos.','#B44D8C',5)
  end
  return result('SYMBIOSIS / 15 SECONDS')
 elseif op=='down' then
  if control.fusion[uuid] or control.locks[uuid] then return failure('MEMBER UNDER PROCEDURE') end
  if not isOnline(uuid,true) then return failure('SURVIVAL / ADVENTURE ONLY') end
  local hp,absorption=numberData(uuid,'Health'),numberData(uuid,'AbsorptionAmount')
  -- Caido restores a fallen player to one health while awaiting revival.
  if not hp or not absorption or hp<=1 then return failure('HEALTH TOO LOW / POSSIBLY DOWNED') end
  -- Magic bypasses armor. Allow for vanilla Protection and Resistance together.
  local damage=math.ceil((hp+math.max(0,absorption)+1)*25)
  if not memberExec(uuid,'execute unless entity @s[nbt={Health:1.0f}] run damage @s '..damage..' minecraft:magic',true) then
   return failure('IMPACT DAMAGE NOT APPLIED')
  end
  if numberData(uuid,'Health')==1 then return result('IMPACT APPLIED / CHECK NATIVE DOWN') end
  return result('IMPACT APPLIED / DOWN NOT CONFIRMED')
 end
 return failure('INVALID OPERATION')
end

local function pocketServer()
 local file='omnis_pocket.cfg'
 while not fs.exists(file) do sleep(5) end
 local f=fs.open(file,'r'); local cfg=textutils.unserialize(f.readAll()); f.close()
 if type(cfg)~='table' or type(cfg.id)~='number' or type(cfg.token)~='string' or #cfg.token<16 or type(cfg.owner)~='string' or not cfg.owner:match('^[%w_]+$') then while true do sleep(60) end end
 local puppetOperators={cfg.owner}
 if cfg.owner=='OBLV09' then puppetOperators[2]='KORPS23'
 elseif cfg.owner=='KORPS23' then puppetOperators[2]='OBLV09' end
 local function allowedPuppetOperator(name)
  for _,operator in ipairs(puppetOperators) do if operator==name then return true end end
  return false
 end
 local function onlinePuppetOperators()
  local names={}
  for _,name in ipairs(puppetOperators) do
   if commands.exec('execute if entity @a[name='..name..',limit=1]') then names[#names+1]=name end
  end
  return names
 end
 local opened=false
 while not opened do
  for _,side in ipairs(peripheral.getNames()) do
   if peripheral.hasType(side,'modem') and peripheral.call(side,'isWireless') then rednet.open(side); opened=true end
  end
  if not opened then sleep(5) end
 end
 local function discoverPlayers(all)
  local names,seen={},{}
  local function collect(command,worldwide)
   local ok,out=commands.exec(command)
   if not ok then return end
   for _,line in ipairs(out or {}) do
    local a,b,c,d=line:match('%[I;%s*([%-%d]+),%s*([%-%d]+),%s*([%-%d]+),%s*([%-%d]+)%s*%]')
    if a then
     local hex=('%08x%08x%08x%08x'):format(tonumber(a)%4294967296,tonumber(b)%4294967296,tonumber(c)%4294967296,tonumber(d)%4294967296)
     local uuid=hex:sub(1,8)..'-'..hex:sub(9,12)..'-'..hex:sub(13,16)..'-'..hex:sub(17,20)..'-'..hex:sub(21)
     if not seen[uuid] then
      seen[uuid]=true
      local label=line:match('^(.-) has the following entity data:') or line:match('^(.-) possui') or line:match('^(.-) tem') or uuid
      local selector=uuidSelector(uuid)
      local status=controlStatus(uuid)
      if status=='AVAILABLE' and not all then
       if commands.exec('execute if entity '..uuidSelector(uuid,',tag=vesper_puppet_body')) then
        status='PUPPET_BODY'
       elseif commands.exec('execute if entity '..uuidSelector(uuid,',tag=vesper_puppet_active')) then
        status='PUPPET'
       elseif not commands.exec('execute if entity '..uuidSelector(uuid,',tag=oblivio_member')) then
        status='UNREGISTERED'
       end
      end
      names[#names+1]={id=uuid,label=label,status=status,selector=selector,worldwide=worldwide}
     end
    end
   end
  end
  if all then
   collect('execute as @a[tag=!oblivio,tag=!oblivio_member] run data get entity @s UUID',true)
  else
   collect('execute as @a[tag=oblivio_member] run data get entity @s UUID',true)
   collect('execute as @a[tag=oblivio,tag=!oblivio_member] run data get entity @s UUID',true)
   collect('execute at '..cfg.owner..' as @a[distance=..32,name=!'..cfg.owner..'] run data get entity @s UUID',false)
  end
  table.sort(names,function(a,b)
   if a.worldwide~=b.worldwide then return a.worldwide end
   if a.label~=b.label then return a.label:lower()<b.label:lower() end
   return a.id<b.id
  end)
  return names
 end
 local last=0
 local nextService=0
 while true do
  if os.epoch('utc')>=nextService then
   nextService=os.epoch('utc')+1000
   local ok,err=pcall(serviceControl)
   if not ok then control.lastError=tostring(err) end
  end
  local id,r=rednet.receive('omnis.signal.v1',0.25)
  if id==cfg.id and type(r)=='table' and r.token==cfg.token and type(r.seq)=='number' then
   local function handle()
    if r.op=='near' then return {ok=true,names=discoverPlayers()} end
    if r.op=='puppet_targets' then return {ok=true,names=discoverPlayers(true)} end
    if r.op=='puppet_operators' then return {ok=true,names=onlinePuppetOperators()} end
    if r.op=='puppet' then
     if not uuidSelector(r.target) then return failure('INVALID TARGET') end
     local action=r.action
     if action~='stop' and action~='step' and action~='body' and action~='guard' and action~='toy' then
      return failure('INVALID PUPPET ACTION')
     end
     if not isOnline(r.target) then return failure('MEMBER OFFLINE') end
     if action~='stop' then
      if not commands.exec('execute if entity '..uuidSelector(r.target,',tag=oblivio_member')) then
       return failure('OBLIVIO MEMBER TAG REQUIRED')
      end
      if control.locks[r.target] or control.fusion[r.target] then return failure('MEMBER UNDER PROCEDURE') end
     end
     if action=='toy' and r.victim~='all' and not uuidSelector(r.victim) then return failure('INVALID PUPPET VICTIM') end
     if action=='step' and (type(r.direction)~='string' or #r.direction>16) then return failure('INVALID PUPPET DIRECTION') end
     local operator=r.operator
     if operator==nil then operator=onlinePuppetOperators()[1] or cfg.owner end
     if not allowedPuppetOperator(operator) then return failure('PUPPET OPERATOR NOT AUTHORIZED') end
     local ok,errors=dispatchStored(r.target,'vesper_puppet',{action=action,owner=operator,
      victim=action=='toy' and r.victim or nil,direction=action=='step' and r.direction or nil})
     return ok and result('PUPPET / '..action:upper()) or failure(errors and errors[1] or 'PUPPET REQUEST REJECTED')
    end
    if r.op=='locks' then return {ok=true,names=listLocks()} end
    if r.op=='release' then
     if not uuidSelector(r.target) then return failure('INVALID TARGET') end
     return releaseLock(r.target)
    end
    if r.op=='paralyze' or r.op=='symbiosis' or r.op=='down' then
     for _,n in ipairs(discoverPlayers()) do
      if n.id==r.target then
       if not commands.exec('execute if entity '..uuidSelector(n.id,',tag=oblivio_member')) then
        return failure('OBLIVIO MEMBER TAG REQUIRED')
       end
       return executeControl(r.op,n)
      end
     end
     return failure('PLAYER OFFLINE OR OUT OF RANGE')
    end
    if r.op~='send' then return {ok=false,error='INVALID REQUEST'} end
    if os.epoch('utc')-last<1500 then return {ok=false,error='WAIT BEFORE SENDING'} end
    local allowed; for _,n in ipairs(discoverPlayers()) do if n.id==r.target then allowed=n.selector; break end end
    if not allowed then return {ok=false,error='PLAYER OFFLINE OR OUT OF RANGE'} end
    if type(r.msg)~='string' or #r.msg<1 or #r.msg>240 or type(r.sub)~='string' or #r.sub>120 then return {ok=false,error='INVALID TEXT'} end
    if type(r.color)~='string' or not r.color:match('^#%x%x%x%x%x%x$') then return {ok=false,error='INVALID COLOR'} end
    if r.kind~='chat' and r.kind~='panel' and r.kind~='title' and r.kind~='actionbar' then return {ok=false,error='INVALID TYPE'} end
    local font=({default='minecraft:default',uniform='minecraft:uniform',alt='minecraft:alt'})[r.font] or 'minecraft:default'
    local duration=math.max(3,math.min(30,math.floor(tonumber(r.duration) or 5)))
    local payload=textutils.serializeJSON({text=r.msg,color=r.color,font=font,bold=r.bold==true,italic=r.italic==true,underlined=r.underlined==true})
    local n=allowed; local ok,out
    local prefix='execute as '..n..' at @s run '
    local function send(cmd) return commands.exec(prefix..cmd) end
    last=os.epoch('utc')
    if r.kind=='panel' or r.kind=='chat' then
     ok,out=painterHud(r.target,'vesper_hud_message',{text=r.msg,duration=duration,sender=cfg.owner})
    elseif r.kind=='title' then
     ok,out=send('title @s times 10 '..(duration*20)..' 10')
     if ok then ok,out=send('title @s subtitle '..textutils.serializeJSON({text=r.sub,color='white'})) end
     if ok then ok,out=send('title @s title '..payload) end
    else
     ok,out=send('title @s actionbar '..payload)
     if ok then signalBars[n]={payload=payload,deadline=os.epoch('utc')+duration*1000} end
    end
    if ok and r.sound==true then send('playsound minecraft:block.note_block.pling master @s ~ ~ ~ 1 1') end
    return {ok=ok,error=not ok and ('COMMAND FAILED: '..(type(out)=='table' and table.concat(out,' ') or tostring(out))) or nil}
   end
   local safe,res=pcall(handle); if not safe then res={ok=false,error='SERVER ERROR'} end
   res.seq=r.seq; rednet.send(id,res,'omnis.signal.reply.v1')
  end
 end
end
local function admin()
 local rawPrint=print
 local function print(...) local a={}; for i=1,select('#',...) do a[i]=tostring(select(i,...)):upper() end; rawPrint(table.unpack(a)) end
 local menus={
 MAIN={{'Target management','TARGETS'},{'Radar configuration','RADAR'},{'Tactical deployment','DEPLOY'},{'GPU and diagnostics','GPU'},{'SIGNAL / COMMUNICATION','SIGNAL'},{'VESPER CONTROL','VESPER'}},
 VESPER={{'REGISTER EQUIPPED TECH','TECH_ADD'},{'REMOVE TECH ID','TECH_REMOVE'},{'CONTROL STATUS','CONTROL_STATUS'}},
 SIGNAL={{'COMPOSE MESSAGE','SIGNAL_NEW'},{'REPEAT LAST MESSAGE','SIGNAL_REPEAT'}},
 DEPLOY={{'Teleport to player','TP'},{'Deploy 5 blocks behind','TP5'},{'Deploy 10 blocks behind','TP10'},{'Return to previous position','TPRETURN'},{'Toggle auto spectator','SPECTATOR'},{'Return timer','TIMER'}},
 TARGETS={{'Register nickname','ADD'},{'Remove nickname','REMOVE'},{'Live intelligence','list'},{'Select tracked player','SELECT'},{'Edit SMP alias','ALIAS'}},
 RADAR={{'Range: 256,000 blocks','range 256000'},{'Range: 1,000,000 blocks','range 1000000'}},
 GPU={{'Connection status','gpu-status'},{'Enumerate displays','gpu-list'},{'Reconnect GPU','gpu-retry'},{'Enable GPU','gpu-bind left 0 2624 810'}}
 }
 local section,choice='MAIN',1
 local function paint(x,y,v,fg,bg)
  local w,h=term.getSize(); if y>h or x>w then return end
  term.setCursorPos(x,y); term.setTextColor(fg or colors.white); term.setBackgroundColor(bg or colors.black); term.write(tostring(v):upper():sub(1,w-x+1))
 end
 local function dashboard()
  local w,h=term.getSize(); term.setBackgroundColor(colors.black); term.clear()
  paint(1,1,string.rep(' ',w),colors.white,colors.purple); paint(2,1,'OBLIVIO / OMNIS 4.1.3',colors.white,colors.purple)
  paint(2,2,'STRATEGIC INTELLIGENCE / '..section,colors.lightGray)
  local online=0; for _,t in ipairs(db.targets) do if runtime[t.name] and runtime[t.name].online then online=online+1 end end
  paint(2,4,'GPU '..(gpu and 'ONLINE' or 'OFFLINE'),gpu and colors.lime or colors.purple)
  paint(24,4,'LIVE '..online..'/'..#db.targets,colors.white)
  paint(2,5,db.returnPosition and db.returnPosition.deadline and ('RETURN IN '..math.max(0,math.ceil((db.returnPosition.deadline-os.epoch('utc'))/1000))..'s') or ('RANGE '..db.range..' BLOCKS'),colors.lightGray); paint(2,6,string.rep('-',w-2),colors.gray)
  for i,v in ipairs(menus[section]) do
   local active=i==choice; local bg=active and colors.purple or colors.black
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
 local function pick(items)
  if #items==0 then return nil end
  local n=1
  while true do
   local w,h=term.getSize(); term.setBackgroundColor(colors.black); term.clear()
   paint(2,1,'OBLIVIO / SELECT',colors.white,colors.purple)
   local cap=math.max(1,h-5); local first=math.floor((n-1)/cap)*cap+1
   for j=first,math.min(#items,first+cap-1) do paint(2,3+j-first,(j==n and '> ' or '  ')..items[j],colors.white,j==n and colors.purple or colors.black) end
   paint(2,h-1,'W/S MOVE  ENTER SELECT  Q BACK',colors.lightGray)
   local _,k=os.pullEvent('key')
   if k==keys.w or k==keys.up then n=(n-2)%#items+1 elseif k==keys.s or k==keys.down then n=n%#items+1 elseif k==keys.q then return nil elseif k==keys.enter then return n end
  end
 end
 local function targetPick()
  local names={}; for i,t in ipairs(db.targets) do names[i]=displayName(t)..' / '..t.name end
  local i=pick(names); return i and db.targets[i],i
 end
 local function signal(repeatLast)
  local m
  if repeatLast then m=db.lastSignal; if not m then print('NO SAVED MESSAGE'); return end
  else
   local kinds={'CHAT','TITLE','ACTION BAR'}
   local k=pick(kinds); if not k then return end
   term.clear(); term.setCursorPos(1,2)
   local msg=prompt('MESSAGE:'); if msg=='' then return end
   local sub=k==2 and prompt('SUBTITLE (OPTIONAL):') or ''
   local palette={'white','gray','dark_gray','red','dark_red','gold','yellow','green','dark_green','aqua','dark_aqua','blue','dark_blue','light_purple','dark_purple','black','CUSTOM RGB'}
   local c=pick(palette); if not c then return end
   local color=palette[c]
   if c==#palette then term.clear(); term.setCursorPos(1,2); color=prompt('HEX COLOR (#RRGGBB):'); if not color:match('^#%x%x%x%x%x%x$') then print('INVALID COLOR'); return end end
   local styles={'NORMAL','BOLD','ITALIC','BOLD + ITALIC','UNDERLINED','OBFUSCATED','STRIKETHROUGH'}
   local st=pick(styles); if not st then return end
   local f=pick({'DEFAULT FONT','UNIFORM FONT','GALACTIC FONT'}); if not f then return end
   local duration=5
   if k~=1 then local d=pick({'3 SECONDS','5 SECONDS','10 SECONDS','30 SECONDS'}); if not d then return end; duration=({3,5,10,30})[d] end
   local sounds={'NONE','minecraft:block.note_block.pling','minecraft:block.note_block.bass','minecraft:entity.experience_orb.pickup','minecraft:block.bell.use'}
   local si=pick({'NO SOUND','PING','LOW ALERT','NOTIFICATION','BELL'}); if not si then return end
   m={kind=k,msg=msg,sub=sub,color=color,bold=st==2 or st==4,italic=st==3 or st==4,underlined=st==5,obfuscated=st==6,strikethrough=st==7,font=({'minecraft:default','minecraft:uniform','minecraft:alt'})[f],duration=duration,sound=sounds[si]}
  end
  local dest=pick({'SELECT REGISTERED PLAYER','ALL REGISTERED PLAYERS','TEST ON KORPS23'}); if not dest then return end
  local names={}
  if dest==1 then local t=targetPick(); if not t then return end; names[1]=t.name
  elseif dest==2 then for _,t in ipairs(db.targets) do names[#names+1]=t.name end
  else names[1]='KORPS23' end
  if #names==0 then print('NO RECIPIENTS'); return end
  if pick({'CANCEL','SEND: '..m.msg})~=2 then return end
  local payload=textutils.serializeJSON({text=m.msg,color=m.color,bold=m.bold,italic=m.italic,underlined=m.underlined,obfuscated=m.obfuscated,strikethrough=m.strikethrough,font=m.font})
  local sent=0
  for _,n in ipairs(names) do
   if n:match('^[%w_]+$') and #n<=16 then
    local ok
    if m.kind==1 then ok=commands.exec('tellraw '..n..' '..payload)
    elseif m.kind==2 then
     commands.exec('title '..n..' times 10 '..(m.duration*20)..' 10')
     commands.exec('title '..n..' subtitle '..textutils.serializeJSON({text=m.sub,color='white'}))
     ok=commands.exec('title '..n..' title '..payload)
    else ok=commands.exec('title '..n..' actionbar '..payload) end
    if ok then
     sent=sent+1
     if m.sound~='NONE' then commands.exec('execute at '..n..' run playsound '..m.sound..' master '..n..' ~ ~ ~ 1 1') end
     if m.kind==3 then signalBars[n]={payload=payload,deadline=os.epoch('utc')+m.duration*1000} end
    end
   end
  end
  db.lastSignal=m; save(); term.clear(); term.setCursorPos(1,2); print('SIGNAL SENT: '..sent..' / '..#names)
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
  local line=choose(); term.setBackgroundColor(colors.black); term.clear(); term.setCursorPos(1,1); term.setTextColor(colors.purple); local tw,th=term.getSize()
  paint(1,1,string.rep(' ',tw),colors.white,colors.purple)
  paint(2,1,'OBLIVIO / OPERATIONS',colors.white,colors.purple)
  paint(2,3,section..' / '..menus[section][choice][1],colors.lightGray)
  paint(2,4,string.rep('-',tw-2),colors.gray)
  term.setCursorPos(2,6); term.setBackgroundColor(colors.black); term.setTextColor(colors.white)
  if line=='TECH_ADD' then
   local t=targetPick()
   if t and t.name:match('^[%w_]+$') and #t.name<=16 then
    local labels,ids={},{}
    for _,slot in ipairs(equipment) do
     local id=itemId(t.name,slot[2])
     if id then labels[#labels+1]=slot[1]..': '..id; ids[#ids+1]=id end
    end
    local i=pick(labels)
    if i and pick({'CANCEL','REGISTER '..ids[i]})==2 then
     control.technology[ids[i]]=true; save(); print('TECHNOLOGY REGISTERED')
    elseif #ids==0 then print('NO EQUIPPED ITEMS / OFFLINE') end
   end
   line='noop'
  elseif line=='TECH_REMOVE' then
   local ids={}
   for id,enabled in pairs(control.technology) do if enabled then ids[#ids+1]=id end end
   table.sort(ids)
   local i=pick(ids)
   if i and pick({'CANCEL','REMOVE '..ids[i]})==2 then
    control.technology[ids[i]]=nil; save(); print('TECHNOLOGY REMOVED')
   elseif #ids==0 then print('NO REGISTERED TECH') end
   line='noop'
  elseif line=='CONTROL_STATUS' then
   local locks,fusions,tech=0,0,0
   for _ in pairs(control.locks) do locks=locks+1 end
   for _ in pairs(control.fusion) do fusions=fusions+1 end
   for _ in pairs(control.technology) do tech=tech+1 end
   print('PARALYSIS: '..locks); print('SYMBIOSIS: '..fusions); print('TECH IDS: '..tech)
   if control.lastError then print('LAST CONTROL ERROR: '..control.lastError) end
   line='noop'
  elseif line=='SIGNAL_NEW' or line=='SIGNAL_REPEAT' then signal(line=='SIGNAL_REPEAT'); line='noop'
  elseif line=='TP' or line=='TP5' or line=='TP10' or line=='TPRETURN' then
   local mode=line=='TPRETURN' and 'return' or line=='TP5' and '5' or line=='TP10' and '10' or 'direct'
   local nick=''
   if mode~='return' then
    local t=targetPick(); if t then nick=t.name end
   end
   if (mode=='return' or nick~='') and pick({'Cancel','Confirm deployment'})==2 then if not busy then busy=true; local safe,ok,msg=pcall(deployment,nick,mode); busy=false; print(safe and msg or tostring(ok)) end else print('Cancelled') end
   line='noop'
  elseif line=='TIMER' then
   local durations={15,30,60,120,300,600,900,1800}
   local labels={}; for i,v in ipairs(durations) do labels[i]=v..' seconds' end
   local i=pick(labels); if i then db.deploySeconds=durations[i]; save() end; line='noop'
  elseif line=='SPECTATOR' then db.autoSpectator=db.autoSpectator==false; save(); print('Auto spectator: '..tostring(db.autoSpectator)); line='noop'
  elseif line=='ADD' then local nick=prompt('Minecraft username: '); local alias=prompt('SMP alias (optional): '); line='add '..nick..(alias~='' and ' '..alias or '')
  elseif line=='ALIAS' then local t=targetPick(); line=t and ('alias '..t.name..' '..prompt('New SMP alias: ')) or 'noop'
  elseif line=='REMOVE' then local t=targetPick(); line=t and pick({'Cancel','Confirm removal'})==2 and ('remove '..t.name) or 'noop'
  elseif line=='RANGE' then line='range '..prompt('Range (min 256000): ')
  elseif line=='ORIGIN' then line='origin '..prompt('X Z: ')
  elseif line=='DIM' then line='dim '..prompt('Dimension: ')
  elseif line=='SELECT' then local t,i=targetPick(); if t then selected=i end; line='noop'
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
parallel.waitForAny(poll,render,touch,admin,autosave,deployTimer,signalWorker,pocketServer)
