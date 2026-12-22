param([string]$Output='results/ember-20261217/holdout-prep')
$ErrorActionPreference='Stop'
$exclude='results/ember-20261217/exclude-sha256.txt'
if((Get-FileHash $exclude).Hash -ne '50CD034F81790CF24193E2FB4CBE213C68D006C75587F33F0B5E3A84E020D3A1'){throw 'Exclusions changed'}
$seen=[Collections.Generic.HashSet[string]]::new([string[]](Get-Content $exclude))
$null=New-Item -ItemType Directory -Path $Output
$rows=foreach($arch in 'System32','SysWOW64'){
 foreach($ext in 'exe','dll'){
  $count=0
  $pool=Get-ChildItem -LiteralPath "$env:SystemRoot\$arch" -Filter "*.$ext" -File | Where-Object {$_.Length -gt 0 -and $_.Length -le 64MB -and !$_.LinkType} | Sort-Object Name
  foreach($f in ($pool | Get-Random -SetSeed 2026 -Count $pool.Count)){
   if($count -ge 64){break}
   try{
    $h=(Get-FileHash -LiteralPath $f.FullName).Hash.ToLowerInvariant()
    if($seen.Contains($h)){continue}
    $sig=Get-AuthenticodeSignature -LiteralPath $f.FullName
    if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*'){continue}
    $br=[IO.BinaryReader]::new([IO.File]::OpenRead($f.FullName))
    try{
     if($br.ReadUInt16() -ne 23117){continue}
     $br.BaseStream.Position=60
     $br.BaseStream.Position=$br.ReadUInt32()
     if($br.ReadUInt32() -ne 17744){continue}
     $machine=$br.ReadUInt16()
    }finally{$br.Dispose()}
    if($machine -notin 332,34404 -or (Get-FileHash -LiteralPath $f.FullName).Hash -ne $h){continue}
    $null=$seen.Add($h)
    $count++
    [pscustomobject]@{sample_id="WIN-$machine-$ext-$count";path=$f.FullName;sha256=$h;size_bytes=$f.Length;machine=$machine;kind=$ext;source='local Windows Microsoft signed';signature=$sig.Status;thumbprint=$sig.SignerCertificate.Thumbprint;review='pending'}
   }catch{Write-Warning $_.Exception.Message}
  }
 }
}
$rows | Export-Csv "$Output/windows-candidates.local.csv" -NoTypeInformation -Encoding utf8BOM
$rows | Group-Object machine,kind | Format-Table Name,Count
