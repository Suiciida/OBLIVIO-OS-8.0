-- OBLIVIO P002 / internal launcher, non-destructive
local v='oblivio_array'
local main=v..'/oblivio8/main.lua'
if not fs.isDriveRoot(v) then
 if not peripheral.hasType('right','array_drive') then printError('ARRAY-00: peripheral right missing'); return end
 local ok,result=pcall(peripheral.call,'right','mountArray',0,v)
 if not fs.isDriveRoot(v) then printError('ARRAY-00 mount failed: '..tostring(result)); return end
end
if not fs.exists(main) or fs.isDir(main) then
 printError('Missing: '..main)
 print('Array contents: '..table.concat(fs.list(v),', '))
 print('Run the P002 installer on the mounted array.')
 return
end
print('ARRAY-00 mounted. Starting OBLIVIO...')
if not shell.run('/'..main) then printError('OBLIVIO failed to start; see error above.') end
