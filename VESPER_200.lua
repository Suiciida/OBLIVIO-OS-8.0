-- VESPER CONTROL EDITION 2.0.0
local file='signal.cfg'
local function ask(label) print(label); return read() end
local cfg
if fs.exists(file) then local f=fs.open(file,'r'); cfg=textutils.unserialize(f.readAll()); f.close() end
if type(cfg)~='table' then
 term.clear(); term.setCursorPos(1,1)
 cfg={server=tonumber(ask('CENTRAL COMPUTER ID:')),token=ask('ACCESS TOKEN:')}
 if not cfg.server or #cfg.token<16 then error('INVALID CONFIGURATION') end
 local f=fs.open(file,'w'); f.write(textutils.serialize(cfg)); f.close()
end
local opened=false
for _,side in ipairs(peripheral.getNames()) do if peripheral.hasType(side,'modem') and peripheral.call(side,'isWireless') then rednet.open(side); opened=true end end
if not opened then error('WIRELESS MODEM REQUIRED') end
local C={base=colors.black,panel=colors.gray,wine=colors.red,violet=colors.purple,rose=colors.magenta,lilac=colors.pink,muted=colors.lightGray,white=colors.white}
if term.isColor() then
 local palette={{C.base,0x10091A},{C.panel,0x25152F},{C.wine,0x70233F},{C.violet,0x512478},{C.rose,0xB44D8C},{C.lilac,0xD28AFF},{C.muted,0xA899B5},{C.white,0xF2E5FA}}
 for _,p in ipairs(palette) do term.setPaletteColor(p[1],p[2]) end
end
local function line(y,txt,fg,bg,center)
 local w,h=term.getSize(); if y<1 or y>h then return end
 txt=tostring(txt):sub(1,w)
 term.setBackgroundColor(bg or C.base); term.setTextColor(fg or C.white)
 term.setCursorPos(1,y); term.clearLine()
 term.setCursorPos(center and math.floor((w-#txt)/2)+1 or 1,y); term.write(txt)
end
local function header(title)
 local w,h=term.getSize()
 term.setBackgroundColor(C.base); term.setTextColor(C.white); term.clear()
 line(1,'V E S P E R',C.white,C.wine,true)
 line(2,'BELLADONNA / BD-085',C.lilac,C.panel,true)
 line(3,string.rep('-',w),C.rose,C.base)
 line(4,title:upper(),C.lilac,C.base,true)
 term.setCursorPos(1,6); term.setBackgroundColor(C.base); term.setTextColor(C.white)
end
local function rpc(r)
 r.token=cfg.token; r.seq=os.epoch('utc'); rednet.send(cfg.server,r,'omnis.signal.v1')
 local deadline=os.epoch('utc')+8000
 while os.epoch('utc')<deadline do
  local id,res=rednet.receive('omnis.signal.reply.v1',math.max(0.05,(deadline-os.epoch('utc'))/1000))
  if id==cfg.server and type(res)=='table' and res.seq==r.seq then return res end
 end
 return {ok=false,error='CENTRAL OFFLINE / OUT OF RANGE'}
end
local function pick(title,items)
 if #items==0 then return nil end
 local i=1
 while true do
  header(title); local w,h=term.getSize(); local cap=math.max(1,h-8); local first=math.floor((i-1)/cap)*cap+1
  for j=first,math.min(#items,first+cap-1) do
   local active=j==i
   line(5+j-first,(active and '> ' or '  ')..tostring(items[j]),active and C.white or C.muted,active and C.violet or C.base)
  end
  line(h-2,(' %02d/%02d  |  SIGNAL'):format(i,#items),C.rose,C.panel)
  line(h-1,'W/S MOVE  ENTER OK',C.lilac,C.base,true)
  line(h,'Q BACK  |  01/01',C.muted,C.base,true)
  local _,k=os.pullEvent('key')
  if k==keys.w or k==keys.up then i=(i-2)%#items+1 elseif k==keys.s or k==keys.down then i=i%#items+1 elseif k==keys.enter or k==keys.numPadEnter then return i elseif k==keys.q then return nil end
 end
end
local function notice(msg,success)
 header(success and 'OPERATION COMPLETE' or 'OPERATION STATUS')
 term.setTextColor(success and C.lilac or C.rose); print(tostring(msg or 'FAILED'):upper())
 term.setTextColor(C.muted); print('ENTER / Q')
 repeat local _,k=os.pullEvent('key') until k==keys.enter or k==keys.numPadEnter or k==keys.q
end
local function cleanName(n,j)
 local name=tostring(n.label or '')
 name=name:gsub('%$','&'):gsub('\21','&'):gsub('\194\167','&'):gsub('\167','&')
 name=name:gsub('&[xX](&%x)(&%x)(&%x)(&%x)(&%x)(&%x)','')
 name=name:gsub('&#%x%x%x%x%x%x',''):gsub('&[0-9a-fA-Fk-oK-OrR]','')
 name=name:gsub(':[%w_%-]+:',''):gsub('^%s+',''):gsub('%s+$','')
 return name~='' and name:upper() or 'MEMBER '..j
end
local function selectMember(locked,puppetTarget)
 header(locked and 'ACTIVE PARALYSIS' or 'SCANNING PLAYERS')
 local res=rpc({op=locked and 'locks' or puppetTarget and 'puppet_targets' or 'near'})
 if not res.ok or type(res.names)~='table' then notice(res.error or 'UPDATE OMNIS'); return end
 if #res.names==0 then notice(locked and 'NO LOCKED MEMBERS' or 'NO PLAYERS FOUND'); return end
 local labels={}
 for j,n in ipairs(res.names) do
  local name=cleanName(n,j)
  local status=n.status=='INCAPACITATED' and ' [D]' or n.status=='PARALYZED' and ' [P]' or n.status=='SYMBIOSIS' and ' [S]' or n.status=='RELEASE PENDING' and ' [Q]' or n.status=='UNREGISTERED' and ' [SEM TAG]' or (n.status=='PUPPET' or n.status=='PUPPET_BODY') and ' [PUPPET]' or n.worldwide and ' [GLOBAL]' or ''
  local w=term.getSize()
  labels[j]=name:sub(1,math.max(1,w-2-#status))..status
 end
 local i=pick(locked and 'LOCKED MEMBERS' or puppetTarget and 'ALVO DO BRINQUEDO' or 'PLAYERS',labels)
 if i then return res.names[i],cleanName(res.names[i],i) end
end
local function compose(target,label)
 local k=pick('DISPLAY',{'OBLIVIO PANEL','TITLE','ACTION BAR'}); if not k then return end
 header('MESSAGE / '..label); local msg=ask('TEXT:'); if msg=='' then return end
 if k==1 then
  local d=pick('DURATION',{'5 SEC','10 SEC','15 SEC'}); if not d then return end
  if pick('SEND TO '..label,{'CANCEL','CONFIRM SEND'})~=2 then return end
  header('TRANSMITTING')
  local reply=rpc({op='send',target=target,kind='panel',msg=msg,sub='',color='#FFFFFF',duration=({5,10,15})[d]})
  return notice(reply.ok and 'PANEL SENT' or (reply.error or 'FAILED'),reply.ok)
 end
 local sub=k==2 and ask('SUBTITLE:') or ''
 local c=pick('COLOR',{'WHITE','RED','GOLD','YELLOW','GREEN','AQUA','BLUE','PURPLE','GRAY','CUSTOM RGB'}); if not c then return end
 local color=({'#FFFFFF','#FF5555','#FFAA00','#FFFF55','#55FF55','#55FFFF','#5555FF','#FF55FF','#AAAAAA'})[c]
 if not color then header('CUSTOM RGB'); color=ask('#RRGGBB:'); if not color:match('^#%x%x%x%x%x%x$') then return notice('INVALID COLOR') end end
 local st=pick('STYLE',{'NORMAL','BOLD','ITALIC','BOLD + ITALIC','UNDERLINE'}); if not st then return end
 local f=pick('FONT',{'DEFAULT','UNIFORM','GALACTIC'}); if not f then return end
 local j=pick('DURATION',{'3 SEC','5 SEC','10 SEC','30 SEC'}); if not j then return end
 local d=({3,5,10,30})[j]
 local sound=pick('SOUND',{'SILENT','PING'}); if not sound then return end
 if pick('SEND TO '..label,{'CANCEL','CONFIRM SEND'})~=2 then return end
 header('TRANSMITTING')
 local reply=rpc({op='send',target=target,kind=k==2 and 'title' or 'actionbar',msg=msg,sub=sub,color=color,bold=st==2 or st==4,italic=st==3 or st==4,underlined=st==5,font=({'default','uniform','alt'})[f],duration=d,sound=sound==2})
 notice(reply.ok and 'MESSAGE SENT' or (reply.error or 'FAILED'),reply.ok)
end
local function operate(member,label,op)
 local text=({paralyze='PARALISIA',release='SOLTAR',symbiosis='SIMBIOSE / 15S',down='DERRUBAR'})[op]
 if not text then return end
 if pick(text..' / '..label,{'CANCEL','CONFIRM '..text})~=2 then return end
 header('EXECUTING '..text)
 local r=rpc({op=op,target=member.id})
 notice(r.ok and (r.message or 'OPERATION ACCEPTED') or r.error,r.ok)
end
local function puppetRequest(member,action,extra)
 local operator
 if action=='body' or action=='toy' or action=='guard' then
  local options=rpc({op='puppet_operators'})
  if not options.ok or type(options.names)~='table' then
   notice(options.error or 'UPDATE OMNIS')
   return false
  end
  if #options.names==0 then notice('NO PUPPET OPERATOR ONLINE'); return false end
  local index=#options.names==1 and 1 or pick('OPERADOR PUPPET',options.names)
  if not index then return false end
  operator=options.names[index]
 end
 local reply=rpc({op='puppet',target=member.id,action=action,operator=operator,victim=action=='toy' and extra or nil,
  direction=action=='step' and extra or nil})
 if not reply.ok then notice(reply.error or 'PUPPET FAILED') end
 return reply.ok
end
local function puppetMove(member)
 local labels={'FRENTE','TRAS','ESQUERDA','DIREITA','SUBIR','DESCER','GIRAR ESQUERDA','GIRAR DIREITA','SHIFT / AGACHAR','SOLTAR','VOLTAR'}
 local directions={'forward','back','left','right','up','down','turn_left','turn_right','sneak'}
 while true do
  local i=pick('CONTROLE CORPORAL',labels)
  if i==#directions+1 then
   if puppetRequest(member,'stop') then notice('PUPPET LIBERADO',true) end
   return
  end
  if not i or not directions[i] then return end
  puppetRequest(member,'step',directions[i])
 end
end
local function puppetMenu(member,label)
 if member.status=='PUPPET_BODY' then return puppetMove(member) end
 if member.status=='PUPPET' then
  if pick('PUPPET / '..label,{'VOLTAR','SOLTAR'})==2 and puppetRequest(member,'stop') then
   notice('PUPPET LIBERADO',true)
  end
  return
 end
 local mode=pick('PUPPET / '..label,{'CONTROLE CORPORAL','BRINQUEDO','GUARDA','VOLTAR'})
 if mode==1 then
  if puppetRequest(member,'body') then puppetMove(member) end
 elseif mode==2 then
  local targetMode=pick('BRINQUEDO',{'ALVO ESPECIFICO','TODOS OS JOGADORES','VOLTAR'})
  local victim,description
  if targetMode==1 then
   local target,name=selectMember(false,true)
   if not target then return end
   if target.id==member.id then return notice('ESCOLHA OUTRO ALVO') end
   victim,description=target.id,name
  elseif targetMode==2 then
   victim,description='all','TODOS OS JOGADORES'
  else return end
  if pick('ATE A MORTE / '..description,{'CANCELAR','CONFIRMAR BRINQUEDO'})==2 and
     puppetRequest(member,'toy',victim) then notice('BRINQUEDO ATIVO',true) end
 elseif mode==3 and puppetRequest(member,'guard') then notice('GUARDA ATIVO',true) end
end
local function memberControl()
 local member,label=selectMember(false)
 if not member then return end
 local ops={'send'}
 local labels={'SEND MESSAGE'}
 local locked=member.status=='PARALYZED' or member.status=='RELEASE PENDING' or member.status=='INCAPACITATED'
 if locked then
  ops[2]='release'; labels[2]='SOLTAR'
 elseif member.status=='AVAILABLE' then
  ops[2]='paralyze'; labels[2]='PARALISIA'
  ops[3]='symbiosis'; labels[3]='SIMBIOSE'
  ops[4]='down'; labels[4]='DERRUBAR'
  ops[5]='puppet'; labels[5]='PUPPET'
 elseif member.status=='PUPPET' or member.status=='PUPPET_BODY' then
  ops[2]='puppet'; labels[2]='PUPPET'
 end
 labels[#labels+1]='BACK'
 local op=ops[pick(label,labels) or 0]
 if op=='send' then compose(member.id,label)
 elseif op=='puppet' then puppetMenu(member,label)
 elseif op then operate(member,label,op) end
end
local function releaseMember()
 local member,label=selectMember(true)
 if member then operate(member,label,'release') end
end
local function home()
 local i,choice=1,nil
 local status,count,frame='SCANNING',nil,0
 local function panel()
  local w,h=term.getSize()
  if h<17 then return end
  line(9,' OMNIS LINK',C.lilac,C.panel)
  line(10,' '..status,status=='OFFLINE' and C.rose or C.lilac,C.base)
  line(12,' MEMBERS',C.muted,C.panel)
  line(13,count and (' %02d'):format(count) or ' --',C.white,C.panel)
  line(14,' RANGE: 32',C.muted,C.base)
  if w>=23 and h>=19 then
   -- CC terminal semigraphics: each character is a 2 by 3 pixel tile.
   local pixels={
    '000333330000',
    '033000003300',
    '300000000030',
    '000222220000',
    '002000002000',
    '000011100000',
    '000100010000',
    '000005000000',
    '000000000000'
   }
   local phase=frame%5
   for ty=0,2 do
    for tx=0,5 do
     local bits=0
     for py=0,2 do
      for px=0,1 do
       local n=tonumber(pixels[ty*3+py+1]:sub(tx*2+px+1,tx*2+px+1))
       if n and n>0 and status~='OFFLINE' and (n==5 or n<=phase) then bits=bits+2^(py*2+px) end
      end
     end
     local fg,bg=C.lilac,C.base
     if bits>=32 then bits=63-bits; fg,bg=bg,fg end
     term.setCursorPos(w-7+tx,9+ty)
     term.setTextColor(fg); term.setBackgroundColor(bg)
     term.write(string.char(128+bits))
    end
   end
   term.setBackgroundColor(C.base); term.setTextColor(C.white)
  end
 end
 local function draw()
  header('PERSONAL TERMINAL')
  local w,h=term.getSize()
  for j,label in ipairs({'MEMBER CONTROL','SOLTAR MEMBER','EXIT'}) do
   line(4+j,(j==i and '> ' or '  ')..label,j==i and C.white or C.muted,j==i and C.violet or C.base)
  end
  line(h-2,(' %02d/03  |  CONTROL'):format(i),C.rose,C.panel)
  line(h-1,'W/S MOVE  ENTER OK',C.lilac,C.base,true)
  line(h,'Q BACK  |  01/01',C.muted,C.base,true)
  panel()
 end
 local function input()
  draw()
  while true do
   local _,k=os.pullEvent('key')
   if k==keys.w or k==keys.up then i=(i-2)%3+1; draw()
   elseif k==keys.s or k==keys.down then i=i%3+1; draw()
   elseif k==keys.enter or k==keys.numPadEnter then choice=i; return
   elseif k==keys.q then return end
  end
 end
 local function poll()
  while true do
   local res=rpc({op='near'})
   if res.ok and type(res.names)=='table' then status='CONNECTED'; count=#res.names
   else status='OFFLINE'; count=nil end
   panel(); sleep(3)
  end
 end
 local function animate()
  while true do sleep(0.35); frame=frame+1; panel() end
 end
 parallel.waitForAny(input,poll,animate)
 return choice
end
while true do local i=home(); if i==1 then memberControl() elseif i==2 then releaseMember() else break end end
