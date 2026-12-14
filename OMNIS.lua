-- OBLIVIO OMNIS 1.0 - CC:Tweaked Command Computer
local path='omnis.db'
local db={targets={},range=256,origin=nil}
if fs.exists(path) then local f=fs.open(path,'r'); local d=textutils.unserialize(f.readAll()); f.close(); if type(d)=='table' and type(d.targets)=='table' then db=d end end
local function save() local f=fs.open(path..'.tmp','w'); f.write(textutils.serialize(db)); f.close(); if fs.exists(path) then fs.delete(path) end; fs.move(path..'.tmp',path) end
local physical=peripheral.find('monitor'); if not physical then error('OMNIS: connect a monitor') end
physical.setTextScale(0.5)
local mon=physical
if not commands then error('OMNIS requires Command Computer') end
local bx,by,bz=commands.getBlockPosition(); db.origin=db.origin or {x=bx,y=by,z=bz}; db.range=db.range or 256

-- Native DirectGPU renderer, explicitly bound to this monitor only.
local gpu,id,info
local gpuError='Not bound'
local buffer,px,py,fg,bg={},1,1,colors.white,colors.black
local palette={[colors.black]={8,9,12},[colors.white]={232,235,239},[colors.red]={235,48,62},[colors.gray]={75,48,55},[colors.lightGray]={157,163,174},[colors.orange]={245,155,62},[colors.lime]={83,224,144}}
local function rgb(c) return table.unpack(palette[c] or palette[colors.white]) end
local function bind()
 gpu=nil; mon=physical
 if not db.gpu then return end
 local c=db.gpu; local g=peripheral.wrap(c.side)
 if not g then gpuError='GPU missing'; return end
 local ok,i=pcall(g.getDisplayInfo,c.id)
 if not ok or not i then gpuError='Display missing'; return end
 gpu,id,info=g,c.id,i; gpuError=nil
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
bind()

local selected=1; local page=1; local phase=0; local hits={}; local runtime={}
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
   local r=runtime[t.name] or {}; runtime[t.name]=r
   if a and b and c then
    local dim=query(t.name,'Dimension'); dim=dim and dim:match('"([^"]+)"') or 'unknown'
    local now=os.epoch('utc'); local old=t.last
    r.speed=0
    if r.online and old and old.dim==dim and now>old.time then r.speed=math.sqrt((a-old.x)^2+(b-old.y)^2+(c-old.z)^2)*1000/(now-old.time) end
    t.last={x=a,y=b,z=c,dim=dim,time=now}; r.online=true
   else r.online=false end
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
 button(2,h-1,' ZOOM + ',function() db.range=math.max(16,db.range/2); save() end); button(12,h-1,' ZOOM - ',function() db.range=math.min(33554432,db.range*2); save() end); button(sx,h-2,' PREV ',function() page=math.max(1,page-1) end); button(sx+8,h-2,' NEXT ',function() page=math.min(math.max(1,math.ceil(#db.targets/rows)),page+1) end); put(23,h-1,'RANGE '..range..'b',colors.lightGray)
end
local function render() while true do phase=(phase+0.12)%(2*math.pi); if gpu then mon=virtual; local ok,e=pcall(function() draw(); flush() end); if not ok then gpuError=tostring(e); gpu=nil; mon=physical end else mon=physical; draw() end; sleep(0.15) end end
local function touch() while true do local _,side,x,y=os.pullEvent('monitor_touch'); if side==peripheral.getName(physical) then for _,b in ipairs(hits) do if y==b.y and x>=b.x and x<b.x+b.n then b.fn(); break end end end end end
local function admin()
 term.clear(); term.setCursorPos(1,1); print('OBLIVIO OMNIS / ADMIN 1.1 / 8x5'); print('gpu-list | gpu-create SIDE X Y Z FACE | gpu-bind SIDE ID WIDTH HEIGHT | gpu-status | gpu-off'); print('add NAME | remove NAME | list | origin X Z | dim ID | range N')
 while true do write('OMNIS> '); local line=read(); local cmd,arg=line:match('^(%S+)%s*(.-)%s*$'); if cmd=='add' and arg:match('^[%w_]+$') and #arg<=16 then local found=false; for _,t in ipairs(db.targets) do if t.name:lower()==arg:lower() then found=true end end; if not found then db.targets[#db.targets+1]={name=arg}; save(); print('Registered') end
 elseif cmd=='remove' then for i=#db.targets,1,-1 do if db.targets[i].name:lower()==arg:lower() then table.remove(db.targets,i) end end; selected=math.max(1,math.min(selected,#db.targets)); page=1; save()
 elseif cmd=='gpu-list' then for _,n in ipairs(peripheral.getNames()) do if peripheral.hasType(n,'directgpu') then local g=peripheral.wrap(n); print(n); for _,i in ipairs(g.listDisplays()) do print(i..' '..textutils.serialize(g.getDisplayInfo(i))) end end end
 elseif cmd=='gpu-create' then local side,x,y,z,face=arg:match('^(%S+)%s+(%-?%d+)%s+(%-?%d+)%s+(%-?%d+)%s+(%a+)$'); if side then local g=peripheral.wrap(side); if g and peripheral.hasType(side,'directgpu') then local ok,i=pcall(g.createDisplayWithResolution,tonumber(x),tonumber(y),tonumber(z),face,8,5,2); if not ok or type(i)~='number' then ok,i=pcall(g.createDisplayAt,tonumber(x),tonumber(y),tonumber(z),face,8,5) end; print(ok and textutils.serialize(i) or tostring(i)); if ok and type(i)=='number' then print(textutils.serialize(g.getDisplayInfo(i))) end end end
 elseif cmd=='gpu-bind' then local side,i,w,h=arg:match('^(%S+)%s+(%d+)%s+(%d+)%s+(%d+)$'); if side and tonumber(w)>0 and tonumber(h)>0 then db.gpu={side=side,id=tonumber(i),width=tonumber(w),height=tonumber(h)}; bind(); save(); print(gpuError or 'GPU bound') end
 elseif cmd=='gpu-off' then db.gpu=nil; bind(); save()
 elseif cmd=='gpu-status' then print(gpuError or 'GPU active')
 elseif cmd=='list' then for _,t in ipairs(db.targets) do print(t.name) end
 elseif cmd=='origin' then local x,z=arg:match('^(%-?%d+)%s+(%-?%d+)$'); if x then db.origin.x=tonumber(x); db.origin.z=tonumber(z); save() end
 elseif cmd=='dim' and arg:match('^[%w_:%-./]+$') then db.dimension=arg; save()
 elseif cmd=='range' and tonumber(arg) and tonumber(arg)>=16 then db.range=tonumber(arg); save()
 else print('add NAME | remove NAME | list | origin X Z | dim ID | range N') end end
end
local function autosave() while true do sleep(10); save() end end
parallel.waitForAny(poll,render,touch,admin,autosave)