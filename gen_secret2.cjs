const crypto=require('crypto');
// secreto de 32 bytes
const secret=crypto.randomBytes(32);
// Tres claves de ofuscacion diferentes
const K1=[0x13,0x7a,0x2c,0x5e,0x91,0x3d,0x66,0x08,0xb4,0x27,0x4f,0x8a,0x1e,0x65,0x2b,0x70];
const K2=[0xe1,0x02,0x55,0x9c,0x30,0x7f,0x18,0xa3,0x44,0x6b,0xdd,0x09,0x82,0x5a,0x37,0xce];
const K3=[0x5b,0x94,0x21,0x6e,0xc7,0x03,0x89,0x4a,0x12,0xf5,0x60,0x2d,0x7b,0xa8,0x3e,0x15];
// Partir en 3 trozos, cada trozo ofuscado con su clave y con prefijo de indice para reensamblar
function obf(part, key, idx){
  const out=Buffer.alloc(part.length);
  for(let i=0;i<part.length;i++) out[i]=part[i]^key[i%key.length]^(idx+1);
  return out.toString('base64');
}
// En vez de partir secuencial, entrelazar: byte i -> trozo i%3
const parts=[Buffer.alloc(11),Buffer.alloc(11),Buffer.alloc(10)];
let p0=0,p1=0,p2=0;
for(let i=0;i<secret.length;i++){ if(i%3===0)parts[0][p0++]=secret[i]; else if(i%3===1)parts[1][p1++]=secret[i]; else parts[2][p2++]=secret[i]; }
const S1=obf(parts[0],K1,0), S2=obf(parts[1],K2,1), S3=obf(parts[2],K3,2);
// Verificar reensamblado
function deobf(s,key,idx){ const b=Buffer.from(s,'base64'); const o=Buffer.alloc(b.length); for(let i=0;i<b.length;i++) o[i]=b[i]^key[i%key.length]^(idx+1); return o; }
const d0=deobf(S1,K1,0),d1=deobf(S2,K2,1),d2=deobf(S3,K3,2);
const rec=Buffer.alloc(32);let r0=0,r1=0,r2=0;
for(let i=0;i<32;i++){ if(i%3===0)rec[i]=d0[r0++]; else if(i%3===1)rec[i]=d1[r1++]; else rec[i]=d2[r2++]; }
console.log('roundtrip_ok=',rec.equals(secret));
console.log('S1='+S1);
console.log('S2='+S2);
console.log('S3='+S3);
// imprimir arrays de claves en hex para pegar
console.log('K1='+JSON.stringify(K1));
console.log('K2='+JSON.stringify(K2));
console.log('K3='+JSON.stringify(K3));
