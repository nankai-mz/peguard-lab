$ErrorActionPreference='Stop'
$d='results/ember-20261217/holdout-prep'
$seen=[Collections.Generic.HashSet[string]]::new([string[]](Get-Content results/ember-20261217/exclude-sha256.txt))
Import-Csv "$d/windows-candidates.local.csv" | ForEach-Object { $null=$seen.Add($_.sha256) }
$counts=@{}
$rows=foreach($root in @($env:ProgramFiles,${env:ProgramFiles(x86)})){
 $pool=Get-ChildItem -LiteralPath $root -Filter *.exe -File -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.Length -gt 0 -and $_.Length -le 64MB -and !$_.LinkType} | Sort-Object FullName
 foreach($f in ($pool | Get-Random -SetSeed 2026 -Count ([Math]::Min(600,$pool.Count)))){
  try{
   $h=(Get-FileHash -LiteralPath $f.FullName).Hash.ToLowerInvariant()
   if($seen.Contains($h)){continue}
   $sig=Get-AuthenticodeSignature -LiteralPath $f.FullName
   if($sig.Status -ne 'Valid'){continue}
   $br=[IO.BinaryReader]::new([IO.File]::OpenRead($f.FullName))
   try{
    if($br.ReadUInt16() -ne 23117){continue}
    $br.BaseStream.Position=60
    $br.BaseStream.Position=$br.ReadUInt32()
    if($br.ReadUInt32() -ne 17744){continue}
    $machine=$br.ReadUInt16()
   }finally{$br.Dispose()}
   $product=$f.VersionInfo.ProductName
   if(!$product -or $counts[$product] -ge 10 -or $machine -notin 332,34404 -or (Get-FileHash -LiteralPath $f.FullName).Hash -ne $h){continue}
   $null=$seen.Add($h)
   $counts[$product]++
   [pscustomobject]@{sample_id="APP-$($h.Substring(0,16))";path=$f.FullName;sha256=$h;size_bytes=$f.Length;machine=$machine;kind='exe';source=$product;signature=$sig.Status;thumbprint=$sig.SignerCertificate.Thumbprint;review='pending'}
  }catch{Write-Warning $_.Exception.Message}
 }
}
$rows | Export-Csv "$d/apps-candidates.local.csv" -NoClobber -NoTypeInformation -Encoding utf8BOM
$rows | Group-Object machine | Format-Table Name,Count
