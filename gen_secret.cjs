const crypto=require('crypto');
const K=[0x42,0x61,0x76,0x69,0x6c,0x6c,0x61,0x2d,0x4c,0x69,0x63,0x2d,0x32,0x30,0x32,0x36];
// secreto real de 32 bytes
const secret=crypto.randomBytes(32);
const out=Buffer.alloc(secret.length);
for(let i=0;i<secret.length;i++) out[i]=secret[i]^K[i%K.length];
const b64=out.toString('base64');
console.log('SECRET_B64='+b64);
// verificar
const back=Buffer.from(b64,'base64');const rec=Buffer.alloc(back.length);
for(let i=0;i<back.length;i++)rec[i]=back[i]^K[i%K.length];
console.log('roundtrip_ok='+rec.equals(secret));
