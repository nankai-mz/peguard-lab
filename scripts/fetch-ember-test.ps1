param([switch]$Tail)
$ErrorActionPreference='Stop'
$base=(Resolve-Path 'results/ember-20261217/external-v1').Path
$items=if($Tail){Get-Content "$base/tree.json" -Raw | ConvertFrom-Json | Where-Object path -like 'Win*_test.zip' | ForEach-Object { [pscustomobject]@{arch=$_.path.Split('_')[0];start=$_.size-65536;size=$_.size;length=65536;id='tail'} }}else{Get-Content "$base/ranges.json" -Raw|ConvertFrom-Json}
$items | ForEach-Object -Parallel {
 $ErrorActionPreference='Stop'
 $part=$_
 $path=Join-Path $using:base "$($part.arch)-$($part.id).bin"
 if((Test-Path -LiteralPath $path) -and (Get-Item -LiteralPath $path).Length -eq $part.length){return}
 $url="https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/$($part.arch)_test.zip"
 foreach($try in 1..3){
  $client=[Net.Http.HttpClient]::new()
  try{
   $client.Timeout=[TimeSpan]::FromSeconds(150)
   $client.DefaultRequestHeaders.Range=[Net.Http.Headers.RangeHeaderValue]::new($part.start,($part.start+$part.length-1))
   $resp=$client.GetAsync($url+"?download=true&range=$($part.start)&len=$($part.length)&try=$try",[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
   $range=$resp.Content.Headers.ContentRange
   if([int]$resp.StatusCode -ne 206 -or $range.From -ne $part.start -or $range.Length -ne $part.size -or $range.To -ne $part.start+$part.length-1){throw "Unexpected range $range $($resp.StatusCode)"}
   $b=[byte[]]::new($part.length)
   $resp.Content.ReadAsStream().ReadExactly($b)
   [IO.File]::WriteAllBytes($path,$b)
   "$path $($b.Length)"
   break
  }catch{Write-Warning "$($part.arch) $($part.id) $($_.Exception.Message)";if($try -eq 3){throw}}
  finally{$client.Dispose()}
 }
} -ThrottleLimit 4


