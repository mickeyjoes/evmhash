// No RPC, external wallet, real sender key or network. Offline VM state only.
import assert from 'node:assert/strict'
import {readFileSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {createHash} from 'node:crypto'
import {createVM,runTx} from '@ethereumjs/vm'
import {createLegacyTx} from '@ethereumjs/tx'
import {Mainnet,createCustomCommon} from '@ethereumjs/common'
import {createBlock} from '@ethereumjs/block'
import {Address,Account} from '@ethereumjs/util'
import {Interface,AbiCoder,TypedDataEncoder,getBytes,hexlify,toBeHex,keccak256} from 'ethers'

const [e0,out]=process.argv.slice(2)
const file=p=>readFileSync(join(e0,p))
const json=p=>JSON.parse(file(p))
const buf=x=>Buffer.from(getBytes(x))
const addr=n=>new Address(buf(toBeHex(n,20)))
const ep=addr(0xe011), verifier=addr(0xe012), wallet=addr(0xe013), sender=addr(0xe014)
const word=n=>toBeHex(n,32)
const sha=b=>createHash('sha256').update(b).digest('hex')
const abi=AbiCoder.defaultAbiCoder()
const api=new Interface(['function verifyPure(bytes pk,bytes ctx,bytes m,bytes sig) view returns(bool)'])
const cases=JSON.parse(readFileSync(join(out,'cases.json')))
const wallets=json('evidence/account.json')
const trace=json('evidence/trace.json')
const epArtifact=json('node_modules/@account-abstraction/contracts/artifacts/EntryPoint.json')
const epApi=new Interface(epArtifact.abi)
const keys=json('upstream/bench/corpus/acvp/keygen-tg01.json').vectors
const opFields=['address','uint256','bytes','bytes','bytes32','uint256','bytes32','bytes','bytes']
const tuple='('+opFields.join(',')+')'
const accApi=new Interface(['function validateUserOp('+tuple+',bytes32,uint256) view returns (uint256)',
    'function rotateViaEntryPoint(bytes32)'])
const opType={PackedUserOperation:['sender','nonce','initCode','callData','accountGasLimits','preVerificationGas','gasFees','paymasterAndData'].map((name,i)=>({name,type:opFields[i]}))}
const builds={glaux:'GlauxSlhVerifier',fast:'FastAdapter',compact:'E0Compact',wide:'E0Wide'}
const code=n=>file('build/'+n+'.bin')
const pure=c=>buf(api.encodeFunctionData('verifyPure',[c.pk,c.ctx,c.message,c.sig]))
function charge(data,gas) {
    const tokens=data.reduce((s,b)=>s+(b?4:1),0)
    const intrinsic=21000+4*tokens, floor=21000+10*tokens
    return {bytes:data.length,tokens,intrinsic,floor,total:Math.max(intrinsic+gas,floor)}
}
const report={engine:'@ethereumjs/vm 10.1.3',sender:'synthetic, unsigned envelope with fixed local sender',transactions:[],operations:[]}
const feeds=new Map(cases.map(c=>[c.id,readFileSync(join(out,c.id+'.stream'))]))
async function machine(hardfork) {
    const common=createCustomCommon({chainId:31337},Mainnet,{hardfork})
    const vm=await createVM({common})
    const block=createBlock({header:{gasLimit:30000000n,number:1n,timestamp:1700000000n,baseFeePerGas:1n}},{common})
    assert.equal(common.hardfork(),hardfork)
    await vm.stateManager.putAccount(sender,new Account(0n,10n**18n))
    return {vm,common,block}
}
// Set the mock sender for a local unsigned transaction. The VM still prices
// intrinsic gas and calldata floor, warms addresses and processes the receipt.
async function tx({vm,common,block},to,data,value=0n) {
    const nonce=(await vm.stateManager.getAccount(sender)).nonce
    const gasLimit=BigInt(4000000+charge(data,0).intrinsic)
    const t=createLegacyTx({to,data,nonce,gasPrice:2n,gasLimit,value},{common,freeze:false})
    t.getSenderAddress=()=>sender
    return runTx(vm,{tx:t,block})
}
function inspect(vm,c,observePC=false) {
    const stack=[],frames=[],gasReads=[]
    const stream=feeds.get(c.id)
    assert.equal(sha(stream),c.sha_input_stream)
    let cursor=0,count=0,shaGas=0
    function before(m) {
        const isHash=m.to?.equals(addr(2))
        if(isHash) {
            assert.equal(m.isStatic,true)
            const n=stream.readUInt32BE(cursor)
            cursor+=4
            assert.equal(n,m.data.length)
            assert.ok(stream.subarray(cursor,cursor+n).equals(m.data),c.id+' hash '+count)
            cursor+=n
            count++
        }
        // Snapshot call data on entry because nested calls can reuse memory.
        stack.push(isHash ? m : {to:m.to, depth:m.depth, gasLimit:m.gasLimit, data:Buffer.from(m.data)})
    }
    function after(r) {
        const m=stack.pop(), z=r.execResult
        if(m.to?.equals(addr(2))) {
            shaGas+=Number(z.executionGasUsed)
            if (!z.exceptionError) assert.equal(hexlify(z.returnValue),'0x'+sha(m.data))
        } else frames.push({m,z})
    }
    function step(s) {
        if(s.depth===0 && s.opcode.name==='GAS') gasReads.push([s.pc,Number(s.gasLeft)-2])
    }
    vm.evm.events.on('beforeMessage',before)
    vm.evm.events.on('afterMessage',after)
    if(observePC) vm.evm.events.on('step',step)
    return (full=true)=>{
        vm.evm.events.off('beforeMessage',before)
        vm.evm.events.off('afterMessage',after)
        if(observePC) vm.evm.events.off('step',step)
        assert.equal(stack.length,0)
        if(full) {
            assert.equal(count,c.sha_calls)
            assert.equal(cursor,stream.length)
            assert.equal(shaGas,c.sha_cost)
        }
        return {frames,gasReads,count,shaGas}
    }
}
async function standalone(hf,c,which) {
    const host=await machine(hf), vm=host.vm
    const name=builds[which], runtime=code(name)
    assert.equal(keccak256(runtime),trace[name].keccak)
    await vm.stateManager.putCode(verifier,runtime)
    const b=pure(c)
    assert.equal(sha(b),c.calldata_sha256)
    const end=inspect(vm,c)
    const res=await tx(host,verifier,b)
    const {frames,count,shaGas}=end()
    const z=res.execResult
    assert.equal(z.exceptionError,undefined)
    assert.equal(hexlify(z.returnValue),word(c.valid?1:0))
    assert.equal(frames.length,1)
    const frame=Number(z.executionGasUsed)
    assert.equal(frame,c[which],c.id+' '+which)
    const costs=charge(b,frame)
    assert.equal(Number(res.totalGasSpent),costs.total)
    assert.equal(Number(res.gasRefund),0)
    report.transactions.push({fork:hf,id:c.id,name,valid:c.valid,frame,...costs,matched_SHA_inputs:count,shaGas})
}
async function prepareVM(which) {
    const host=await machine('prague'),{vm,block}=host
    // Evaluate constructor as local code at the synthetic address. No creation transaction.
    const init=buf(epArtifact.bytecode)
    assert.equal(sha(init),wallets.setup.EP_init_sha256)
    await vm.stateManager.putAccount(ep,new Account(1n,0n))
    const {execResult:result}=await vm.evm.runCall({to:ep,code:init,gasLimit:14000000n,caller:sender,block})
    assert.equal(result.exceptionError,undefined)
    assert.equal(keccak256(result.returnValue).slice(2),wallets.setup.EP_runtime_keccak)
    await vm.stateManager.putCode(ep,result.returnValue)
    await vm.stateManager.putCode(wallet,code('BenchAccount'))
    await vm.stateManager.putStorage(wallet,buf(word(0)),buf(keys[0].pk))
    await vm.stateManager.putCode(verifier,code(builds[which]))
    const dep=await tx(host,ep,buf(epApi.encodeFunctionData('depositTo',[wallet.toString()])),10n**15n)
    assert.equal(dep.execResult.exceptionError,undefined)
    return host
}
async function operation(shape,limit,which) {
    const capped=limit===499999
    const id='op-'+shape+(capped?'-cap':'-large')
    const c=cases.find(v=>v.id===id)
    const call=shape==='empty'?'0x':accApi.encodeFunctionData('rotateViaEntryPoint',[keys[1].pk])
    const op=[wallet.toString(),0n,'0x',call,word((BigInt(limit)<<128n)+35000n),250000n,word((1n<<128n)+2n),'0x',c.sig]
    const obj=Object.fromEntries(opType.PackedUserOperation.map(({name},i)=>[name,op[i]]))
    const opHash=TypedDataEncoder.hash({name:'ERC4337',version:'1',chainId:31337,verifyingContract:ep.toString()},opType,obj)
    assert.equal(opHash,c.message)
    const body=buf(abi.encode(opFields,op))
    const single=buf(abi.encode([tuple],[op]))
    assert.ok(single.equals(Buffer.concat([buf(word(32)),body])))
    const bundle=buf(epApi.encodeFunctionData('handleOps',[[op],sender.toString()]))
    const validation=buf(accApi.encodeFunctionData('validateUserOp',[op,opHash,0]))
    const sizes=[body.length,single.length,validation.length,bundle.length]
    assert.deepEqual(sizes,[8288,8320,8388,8420].map(n=>n+(shape==='empty'?0:64)))
    const host=await prepareVM(which),{vm}=host
    const done=inspect(vm,c,true)
    const res=await tx(host,ep,bundle)
    const {frames,gasReads,count,shaGas}=done(!capped)
    const vc=frames.find(f=>f.m.to?.equals(verifier))
    const ac=frames.find(f=>f.m.to?.equals(wallet)&&f.m.depth===1)
    assert.ok(validation.equals(ac.m.data))
    assert.ok(pure(c).equals(vc.m.data))
    assert.equal(Number(ac.m.gasLimit),limit)
    const ref=wallets['aa_'+shape]
    const entry={id,name:builds[which],opHash,limit,tuple:body.length,abi_encode:single.length,
        validateUserOp:validation.length,handleOps:bundle.length,verifier_forwarded:Number(vc.m.gasLimit),
        matched_SHA_inputs:count,shaGas}
    if(capped) {
        assert.ok(res.execResult.exceptionError)
        const reason=epApi.parseError(hexlify(res.execResult.returnValue))
        assert.ok(reason.args[1].includes('AA23'))
        assert.equal(vc.z.exceptionError?.error,'out of gas')
        assert.equal(entry.verifier_forwarded,ref.capped_E0Wide.verifier_forwarded_gas)
        report.operations.push({...entry,result:reason.args[1],verifier:'out of gas'})
        return
    }
    assert.equal(res.execResult.exceptionError,undefined)
    assert.equal(hexlify(vc.z.returnValue),word(1))
    assert.equal(hexlify(ac.z.returnValue),word(0))
    const inner=frames.find(f=>f.m.to?.equals(ep)&&f.m.depth===1)
    const decoded=epApi.decodeFunctionData('innerHandleOp',inner.m.data)
    assert.equal(decoded[1].userOpHash,opHash)
    const pre=Number(decoded[1].preOpGas-op[5])
    const reads=gasReads.filter(([pos])=>[14533,15170,15255].includes(pos))
    assert.equal(reads.length,3)
    const aa26=reads[0][1]-reads[1][1]
    assert.equal(reads[0][1]-reads[2][1],pre)
    const frame=Number(res.execResult.executionGasUsed), verifyGas=Number(vc.z.executionGasUsed)
    const costs=charge(bundle,frame)
    const account=Number(ac.z.executionGasUsed)
    const expected=ref[builds[which]]
    assert.deepEqual(reads,expected.gas_reads_pc_remaining)
    assert.deepEqual([verifyGas,account,aa26,pre,frame,costs.total],[expected.verifier,expected.wallet,expected.AA26_usage,
        expected.validation_preOpGas_minus_PVG,expected.full_handleOps.frame,expected.full_handleOps.total])
    assert.equal(verifyGas,c[which])
    assert.equal(Number(res.totalGasSpent),costs.total)
    assert.equal(Number(res.gasRefund),0)
    assert.equal(hexlify(await vm.stateManager.getStorage(wallet,buf(word(0)))),keys[shape==='empty'?0:1].pk)
    const event=res.execResult.logs.map(([a,t,d])=>epApi.parseLog({topics:t.map(x=>hexlify(x)),data:hexlify(d)})).find(x=>x?.name==='UserOperationEvent')
    assert.equal(event.args.userOpHash,opHash)
    assert.equal(event.args.success,true)
    assert.equal(event.args.nonce,0n)
    report.operations.push({...entry,result:'UserOperationEvent success',gas_reads:reads,verifier:verifyGas,account,
      AA26:aa26,plus_4000:aa26+4000,preOpGas_minus_PVG:pre,frame,...costs})
}
const mode=process.argv[4] || 'all'
assert.ok(['all','standalone','wallet','controls'].includes(mode))
if(mode==='all'||mode==='standalone') {
    for(const fork of ['prague','osaka']) {
        for(const c of cases.slice(0,3)) for(const key of Object.keys(builds)) await standalone(fork,c,key)
        console.log('PASS | '+fork+' | 4 builds x (main fixture, early false, selected positive) | SHA bytes, frames and full transaction gas')
    }
    for(const c of cases.slice(3)) {
        if(c.id.startsWith('op-')) continue
        await standalone('prague',c,'compact')
        if(c.id.startsWith('E1-')) await standalone('prague',c,'wide')
    }
    console.log('PASS | 14 ACVP sigGen Compact and 10 boundary cases per E0 build | independent SHA transcripts')
    assert.equal(report.transactions.length,58)
    writeFileSync(join(out,'ethereumjs-frames.json'),JSON.stringify({engine:report.engine,sender:report.sender,transactions:report.transactions},null,2)+'\n')
}
if(mode==='all'||mode==='wallet') {
    for(const shape of ['empty','rotation']) {
        for(const key of ['wide','compact']) {
            await operation(shape,1500000,key)
            await operation(shape,499999,key)
        }
        console.log('PASS | '+shape+' | EIP-712, ABI, AA26, preOpGas, completed bundles and independently re-signed cap controls')
    }
    assert.equal(report.operations.length,8)
    writeFileSync(join(out,'ethereumjs-wallet.json'),JSON.stringify({engine:report.engine,sender:report.sender,operations:report.operations},null,2)+'\n')
}
if(mode==='all'||mode==='controls') {
    report.transactions=[]
    for(const c of cases.filter(x=>x.id.endsWith('-cap'))) {
        for(const key of ['compact','wide']) await standalone('prague',c,key)
    }
    assert.equal(report.transactions.length,4)
    const rotation=cases.find(x=>x.id==='op-rotation-cap')
    assert.equal(rotation.sha_cost+110*rotation.sha_calls,488706)
    assert.ok(rotation.with_stack>wallets.aa_rotation.capped_E0Wide.verifier_forwarded_gas)
    writeFileSync(join(out,'ethereumjs-controls.json'),JSON.stringify(report.transactions,null,2)+'\n')
    console.log('PASS | capped operation signatures both accepted with sufficient standalone gas')
}
