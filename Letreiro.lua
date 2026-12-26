if not commands then error("Use um Command Computer.") end
local path="storage oblivio:letreiro pedido"
local function show(data)
  local color,delay,b,i,hex=data:match("LET1:(%x%x%x%x%x%x):(%d+):([01])([01]):(%x+)")
  delay=tonumber(delay)
  if not delay or delay<1 or delay>20 or #hex%4~=0 or #hex>180 then return end
  local style='","color":"#'..color..'","bold":'..tostring(b=="1")..',"italic":'..tostring(i=="1")..'}'
  local s=""
  commands.exec("title @a clear")
  commands.exec("title @a times 0 80 10")
  for digit in hex:gmatch("%x%x%x%x") do
    s=s.."\\u"..digit
    commands.exec('title @a title {"text":"'..s..style)
    sleep(delay/20)
  end
end
print("LETREIRO | Online")
print("Aguardando mensagens do chat...")
while true do
  local ok,lines=commands.exec("data get "..path)
  if ok then
    local data=table.concat(lines," ")
    if commands.exec("data remove "..path) then show(data) end
  end
  sleep(0.5)
end
