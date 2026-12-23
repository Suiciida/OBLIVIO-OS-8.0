-- OBLIVIO SIGNAL POCKET 1.0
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
local function header(title)
 term.setBackgroundColor(colors.black); term.setTextColor(colors.white); term.clear(); term.setCursorPos(1,1)
 term.setBackgroundColor(colors.red); term.clearLine(); write(' OBLIVIO / SIGNAL'); term.setBackgroundColor(colors.black)
 term.setCursorPos(1,3); print(title)
end
local function pick(title,items)
 if #items==0 then return nil end
 local i=1
 while true do
  header(title); local w,h=term.getSize(); local cap=math.max(1,h-5); local first=math.floor((i-1)/cap)*cap+1
  for j=first,math.min(#items,first+cap-1) do
   term.setCursorPos(1,4+j-first); term.setBackgroundColor(j==i and colors.red or colors.black); term.clearLine(); write(((j==i and '> ' or '  ')..tostring(items[j]):upper()):sub(1,w))
  end
  term.setBackgroundColor(colors.black); term.setCursorPos(1,h); write('W/S ENTER Q')
  local _,k=os.pullEvent('key')
  if k==keys.w or k==keys.up then i=(i-2)%#items+1 elseif k==keys.s or k==keys.down then i=i%#items+1 elseif k==keys.enter then return i elseif k==keys.q then return nil end
 end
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
local function notice(msg) header('STATUS'); print(msg); print('ENTER / Q'); repeat local _,k=os.pullEvent('key') until k==keys.enter or k==keys.q end
local function compose()
 header('SCANNING 32 BLOCKS'); local res=rpc({op='near'})
 if not res.ok then return notice(res.error) end
 if #res.names==0 then return notice('NO PLAYERS NEARBY') end
 local labels={}; for j,n in ipairs(res.names) do labels[j]=n.label:gsub('&[xX](&%x)(&%x)(&%x)(&%x)(&%x)(&%x)',''):gsub('&#%x%x%x%x%x%x',''):gsub('&[0-9a-fA-Fk-oK-OrR]','') end
 local i=pick('NEARBY PLAYERS',labels); if not i then return end
 local target=res.names[i].id; local label=labels[i]
 local k=pick('DISPLAY',{'CHAT','TITLE','ACTION BAR'}); if not k then return end
 header('MESSAGE / '..label); local msg=ask('TEXT:'); if msg=='' then return end
 local sub=k==2 and ask('SUBTITLE:') or ''
 local c=pick('COLOR',{'WHITE','RED','GOLD','YELLOW','GREEN','AQUA','BLUE','PURPLE','GRAY','CUSTOM RGB'}); if not c then return end
 local color=({'#FFFFFF','#FF5555','#FFAA00','#FFFF55','#55FF55','#55FFFF','#5555FF','#FF55FF','#AAAAAA'})[c]
 if not color then header('CUSTOM RGB'); color=ask('#RRGGBB:'); if not color:match('^#%x%x%x%x%x%x$') then return notice('INVALID COLOR') end end
 local st=pick('STYLE',{'NORMAL','BOLD','ITALIC','BOLD + ITALIC','UNDERLINE'}); if not st then return end
 local f=pick('FONT',{'DEFAULT','UNIFORM','GALACTIC'}); if not f then return end
 local d=5
 if k~=1 then local j=pick('DURATION',{'3 SEC','5 SEC','10 SEC','30 SEC'}); if not j then return end; d=({3,5,10,30})[j] end
 local sound=pick('SOUND',{'SILENT','PING'}); if not sound then return end
 if pick('SEND TO '..label,{'CANCEL','CONFIRM SEND'})~=2 then return end
 header('TRANSMITTING')
 local reply=rpc({op='send',target=target,kind=({'chat','title','actionbar'})[k],msg=msg,sub=sub,color=color,bold=st==2 or st==4,italic=st==3 or st==4,underlined=st==5,font=({'default','uniform','alt'})[f],duration=d,sound=sound==2})
 notice(reply.ok and 'MESSAGE SENT' or (reply.error or 'FAILED'))
end
while true do local i=pick('REMOTE COMMUNICATION',{'NEW MESSAGE','EXIT'}); if i~=1 then break end; compose() end
